# MineWorks — موقع تحميل ملفات (ويدجت / ثيمات / أدوات)

موقع تحميل ثنائي اللغة (عربي RTL / إنجليزي LTR) بتصميم DeskCraft الدافئ، مع لوحة تحكم محمية.

## التشغيل
1. نزّل Node.js (إصدار 18 أو أحدث).
2. افتح التيرمنال جوه الفولدر واكتب: `npm install`
3. (مستحسن جدًا) ولّد مفتاح مصادقة ثنائية للأدمن: `npm run totp` واحتفظ بالمفتاح.
4. حدّد باسورد الأدمن (ومفتاح الـ 2FA لو ولّدته) وشغّل:
   - PowerShell:
     ```powershell
     $env:ADMIN_PASSWORD="باسورد-قوي-12-حرف-على-الأقل"
     $env:ADMIN_TOTP_SECRET="المفتاح-اللي-طلع-من-npm-run-totp"
     npm start
     ```
   - Linux/Mac:
     ```bash
     ADMIN_PASSWORD="باسورد-قوي-12-حرف-على-الأقل" ADMIN_TOTP_SECRET="المفتاح" npm start
     ```
5. الموقع: http://localhost:3000 والأدمن: http://localhost:3000/admin

لو مشغّلتوش في الإنتاج ومفيش `ADMIN_PASSWORD`، السيرفر بيولّد باسورد مؤقت ويطبعه في التيرمنال.
في الإنتاج (`NODE_ENV=production`) السيرفر بيرفض يشتغل لو الباسورد ناقص أو ضعيف (أقل من 12 حرف، أو نوع واحد بس من الحروف، أو بادئة شائعة زي `1234`/`admin`).

## تأمين صفحة الأدمن (خطوط دفاع متتالية)

1. **باسورد قوي + scrypt:** المقارنة بـ scrypt + `timingSafeEqual`، وسياسة الباسورد بترفض الضعيف في الإنتاج.
2. **مصادقة ثنائية TOTP (2FA):** لو `ADMIN_TOTP_SECRET` متظبط، الدخول بيطلب الباسورد + كود 6 أرقام من Google Authenticator / Authy / 1Password. الكود صالح 30 ثانية (بيقبل ±30 ثانية)، وكل كود يتستخدم مرة واحدة بس (ممنوع إعادة الاستخدام). لو المفتاح غلط السيرفر بيحذّر إن الـ 2FA متعطلة.
3. **Rate limiting:** 10 محاولات دخول كل 15 دقيقة لكل IP (حتى لو الباسورد صح بعد الحد بيترفض مؤقتًا)، لحد 300 طلب للصفحة الرئيسية في الدقيقة، و90 تحميل في الدقيقة.
4. **جلسات آمنة:** توكن عشوائي 256-bit متخزن كـ hash في الذاكرة، كوكي `HttpOnly` + `SameSite=Lax` + `Secure` (وباسم `__Host-` على HTTPS)، انتهاء صلاحية تلقائي (ساعتين خمول / 12 ساعة كحد أقصى)، وربط الجلسة بالـ User-Agent. أقصى 25 جلسة. الخروج بيمسح الكوكي وبيبعت `Clear-Site-Data: "cache", "storage"`.
5. **CSRF:** توكن مزدوج (كوكي `HttpOnly` + حقل `_csrf` في كل فورم) على تسجيل الدخول والخروج والرفع والحذف والإعدادات، وبيتغيّر بعد كل تسجيل دخول أو خروج.
6. **Cloudflare Access (اختياري لكن الأقوى):** التحقق من JWT بتوقيع RS256 عبر مفاتيح Cloudflare (JWKS) قبل الوصول لأي مسار تحت `/admin` — يعني أي حد يفتح `/admin` لازم يعدّي من بوابة Zero Trust (إيميل / One-time PIN / Google...) قبل ما يشوف صفحة الدخول أصلًا.
7. **هيدرات أمان على كل الصفحات:** Content-Security-Policy صارمة (`default-src 'none'; script-src 'self'` — مفيش سكربتات inline ولا مصادر خارجية غير Google Fonts)، `X-Content-Type-Options: nosniff`، `X-Frame-Options: DENY`، `Referrer-Policy`، `Permissions-Policy`، `Cross-Origin-Opener-Policy`، `Cross-Origin-Resource-Policy`، وإخفاء `X-Powered-By`. مع HTTPS بتتفعل HSTS و`upgrade-insecure-requests`.
8. **صفحات الأدمن والتحميل:** `noindex, nofollow` + `Cache-Control: no-store` + `Pragma: no-cache`، و`robots.txt` بيمنع `/admin` و`/download/`. الصور والملفات بتتقدّم بـ `Content-Security-Policy: default-src 'none'; sandbox`، والملفات مش بتتقدّم inline أبدًا — التحميل دايمًا عبر `/download/:id` وبـ `Content-Disposition: attachment`.
9. **رفع الملفات:** أسماء عشوائية آمنة، امتدادات محدودة، التحقق من محتوى الصور فعليًا (Magic bytes) للغلاف وصور المعرض وصور الكروت التلقائية، حد أقصى 12 ميجا للصور، وتنظيف الملفات المؤقتة لو الطلب اترفض.
10. **إخراج آمن:** كل النصوص مهروبة (Escaped)، الروابط الخارجية محدودة بـ `https://` (وVirusTotal فقط من دومينه)، وكوكي اللغة `HttpOnly`.

### صفحة الأدمن
- `/admin` محمية بـ: Cloudflare Access (لو مفعّل) → جلسة → CSRF → Rate limit → باسورد (scrypt) → كود 2FA (لو مفعّل).
- الصفحة العامة (صفحة الناس) وصفحة الأدمن منفصلتين تمامًا: مفيش أي رابط أو إشارة للأدمن في الصفحة الرئيسية أو الـ sitemap أو `robots.txt`، وصفحات الأدمن كلها `noindex, nofollow` + `no-store`.
- مفيش أي event handlers inline في الصفحات (كل السلوك في `public/admin.js` و`public/app.js` الخارجيين) عشان CSP تشتغل بأقصى قوة.
- أي طلب مرفوض بسبب CSRF بيتمسح معاه أي ملفات اترفعت في نفس الطلب.

### سجل التحميلات (في لوحة التحكم)
قسم **سجل التحميلات** في `/admin` بيعرض آخر 100 عملية تحميل (والسجل كله بيتخزن في `data/downloads.json` بحد أقصى `DOWNLOAD_LOG_MAX` عملية):
- **الملف:** اسم الملف اللي اتحمّل (وبتظهر علامة «محذوف» لو الملف اتشال بعد كده).
- **مين حمّل:** عنوان IP الزائر الحقيقي (بيجي من `CF-Connecting-IP` عن طريق بروكسي Cloudflare Pages الموثوق، مش من هيدر قابل للتزوير).
- **الجهاز:** نوع الجهاز (كمبيوتر / موبايل / تابلت / بوت-أداة) + نظام التشغيل + المتصفح، متحللين من الـ User-Agent.
- **البلد:** كود الدولة + العلم + الاسم بالعربي (من هيدر `CF-IPCountry` بتاع Cloudflare، وبيظهر «غير معروف» لو الطلب مش جاي من Cloudflare).
- **الوقت:** وقت التحميل (بيتعرض بتوقيت جهازك المحلي، ومخزّن UTC).
- زرار **مسح السجل** بيمسح كل السجل (محمي بـ CSRF + تأكيد).
- السجل نفسه بيتخزن مع الداتا والملفات على الـ Volume بتاع Railway، ومحتاج تفعيل `DOWNLOAD_LOG_MAX` (افتراضي 1000، من 50 لـ 5000).

### متغيرات البيئة
| المتغير | القيمة الافتراضية | الوظيفة |
|---|---|---|
| `ADMIN_PASSWORD` | مؤقت في التطوير | باسورد الأدمن (إلزامي في الإنتاج، 12 حرف على الأقل + أكتر من نوع حروف) |
| `ADMIN_TOTP_SECRET` | — | مفتاح Base32 للمصادقة الثنائية (اعمله بـ `npm run totp`) |
| `NODE_ENV` | — | حطّه `production` على السيرفر |
| `TRUST_PROXY` | `1` في الإنتاج | عدد البروكسيات اللي قدام السيرفر (Cloudflare = 1) |
| `PORT` | `3000` | بورت السيرفر |
| `DATA_DIR` | `./data` | مكان `db.json` والملفات والصور (لازم يكون تخزين دائم — على Railway حطّه على مسار الـ Volume مثل `/data`) |
| `PROXY_SECRET` | — | سر مشترك طويل (64 حرف hex) بين Cloudflare Pages Function وسيرفر Railway؛ بيسمح للسيرفر يثق في IP الزائر الحقيقي والهوست الحقيقي الجايين من البروكسي فقط |
| `ADMIN_VIA_PROXY` | — | `1` = لوحة التحكم ترفض أي طلب مش جاي من البروكسي الموثوق (يعني حتى لو حد عرف رابط Railway المباشر مش هيشوف `/admin`) |
| `FORCE_SECURE_COOKIES` | — | `1` لإجبار الكوكيز على `Secure` حتى لو الكشف عن HTTPS فشل |
| `SESSION_IDLE_MINUTES` | `120` | مدة الخمول قبل انتهاء الجلسة |
| `SESSION_MAX_HOURS` | `12` | أقصى عمر للجلسة |
| `LOGIN_LIMIT_PER_15MIN` | `10` | حد محاولات الدخول لكل IP |
| `DOWNLOAD_LIMIT_PER_MIN` | `90` | حد التحميلات لكل IP في الدقيقة |
| `PAGE_LIMIT_PER_MIN` | `300` | حد طلبات الصفحة الرئيسية لكل IP في الدقيقة |
| `MAX_UPLOAD_MB` | `500` | أقصى حجم للملف المرفوع (من 1 لـ 500 ميجا) |
| `DOWNLOAD_LOG_MAX` | `1000` | أقصى عدد عمليات محفوظة في سجل التحميلات (من 50 لـ 5000) |
| `SITE_URL` | دومين الطلب الحالي | الرابط العام للموقع (مثال: `https://mineworks.com`) — بيستخدم في canonical وsitemap وOpen Graph |
| `GOOGLE_SITE_VERIFICATION` | — | كود التحقق من Google Search Console (بيتحط ميتا تاج في الصفحة الرئيسية) |
| `CF_ACCESS_TEAM_DOMAIN` | — | دومين فريق Cloudflare Zero Trust (مثال: `myteam`) |
| `CF_ACCESS_AUD` | — | الـ Audience tag بتاع تطبيق Access (ممكن أكتر من واحد بفاصلة) |
| `CF_ACCESS_CERTS_URL` | `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs` | مصدر مفاتيح التحقق (نادرًا ما يحتاج تغيير) |

## تحسين محركات البحث (SEO)

الموقع فيه كل أساسيات الـ On-page SEO جاهزة:
- **العنوان والوصف:** `<title>` بشكل `MineWorks — السطر التعريفي`، و`meta description` (حتى 158 حرف) و`meta keywords` و`robots` (`index, follow, max-image-preview:large`).
- **Canonical + hreflang:** رابط canonical لكل لغة، وروابط `hreflang` لـ `ar` و`en` و`x-default`، والصفحة بتغيّر `lang` و`dir` حسب اللغة.
- **Open Graph + Twitter Card:** `og:title` و`og:description` و`og:url` و`og:image` (صورة `public/og-cover.png` بمقاس 1200×630) و`twitter:card=summary_large_image`.
- **بيانات منظمة JSON-LD (Schema.org):** `WebSite` + `Organization` + `CollectionPage` + `ItemList` لكل الملفات (اسم، وصف، تصنيف، حجم، SHA-256، ورابط التحميل، وسعر 0).
- **sitemap.xml:** تلقائي فيه اللغتين مع `lastmod` وروابط اللغة البديلة.
- **robots.txt:** بيسمح بكل الموقع ويمنع `/download/` وبيشاور على الـ sitemap (ومن غير أي إشارة لمسار لوحة التحكم — صفحات الأدمن محمية بـ `noindex` في الهيدر والـ meta).
- **أيقونات و PWA:** `favicon.svg` و`favicon.ico` و`icon-192.png` و`icon-512.png` و`apple-touch-icon.png` و`site.webmanifest` (الاسم MineWorks) و`theme-color`.
- **Headings وسيمانتك:** `h1` واحد للهيرو + `h2` مخفي لقسم الملفات + `h3` لكل ملف + عناصر HTML5 (`header`/`main`/`section`/`footer`).

### خطوات الترتيب في Google (مهمة)
1. ارفع الموقع على دومين حقيقي بـ HTTPS، وحط `SITE_URL=https://yourdomain.com` في متغيرات البيئة (مهم جدًا عشان الـ canonical والـ sitemap والـ og:image يبقوا بالدومين الصح).
2. اعمل حساب [Google Search Console](https://search.google.com/search-console) وأضف الدومين، وحط كود التحقق في `GOOGLE_SITE_VERIFICATION`.
3. من Search Console → Sitemaps → أضف `https://yourdomain.com/sitemap.xml`.
4. استخدم **URL Inspection → Request Indexing** للصفحة الرئيسية.
5. اعمل باك لينكس حقيقية (مشاركة الموقع في مجتمعات/منتديات/ريديت/تويتر/فيسبوك، ومواقع الأدوات العربية) — الـ backlinks أهم عامل للترتيب الأول.
6. انشر محتوى حقيقي كل فترة (ملفات جديدة بأسماء ووصف مفيدين) لأن المحتوى المحدث بيترتب أحسن.
7. راقب **Core Web Vitals** في Search Console (الصفحة سريعة جدًا أصلًا: CSS/JS صغيرين، صور lazy، خطوط بـ `display=swap`).

> ملحوظة بصراحة: مفيش كود يقدر «يضمن» المركز الأول في Google — ده بيعتمد على المنافسين والباك لينكس وعمر الدومين. اللي اتعمل هنا هو كل حاجة تقنية ممكنة (On-page SEO كامل + sitemap + robots + structured data + سرعة + موبايل + لغتين)، والباقي عليك في Search Console والمحتوى والباك لينكس.

## النشر على Cloudflare Pages + Railway (الطريقة الجاهزة في المشروع)

المشروع متجهّز بنسختين متكاملتين:

- **الواجهة على Cloudflare Pages:** الملفات الثابتة (`public/`: CSS/JS/الأيقونات/`og-cover.png`/`site.webmanifest`) بتتخدم من شبكة Cloudflare مباشرة، والـ Function في `functions/[[path]].js` بتعمل **بروكسي شفاف** لكل المسارات الديناميكية (الرئيسية، `/admin*`، `/download/*`، `/shots/*`، `robots.txt`، `sitemap.xml`) لسيرفر Express على Railway.
- **السيرفر + الداتابيز على Railway:** Express + `data/` (فيه `db.json` وقاعدة البيانات والملفات والصور) على **Volume دائم** — كل طبقات الحماية العشرة شغالة هناك زي ما هي (scrypt، 2FA، CSRF، Rate limiting بعنوان الزائر الحقيقي، الجلسات...).

```
الزائر → Cloudflare Pages (ثابت + Function بروكسي) → Railway (Express + Volume /data)
```

البروكسي بيبعت مع كل طلب سر مشترك (`PROXY_SECRET`) + عنوان الزائر الحقيقي (`CF-Connecting-IP` → `X-Real-IP`) + الهوست الحقيقي. السيرفر على Railway مش بيثق في الهيدرز دي إلا لو السر مطابق، وكمان `ADMIN_VIA_PROXY=1` بيقفل `/admin*` قدام أي طلب مباشر مش جاي من البروكسي.

### 1) تجهيز Railway (السيرفر + الداتابيز)
1. ارفع المشروع على GitHub (فيه `railway.json` و`.node-version` و`.gitignore` جاهزين).
2. من [Railway](https://railway.com) → **New Project → Deploy from GitHub repo** واختار الريبو.
3. من تبويب **Variables** حط:
   | المتغير | القيمة |
   |---|---|
   | `NODE_ENV` | `production` |
   | `ADMIN_PASSWORD` | باسورد قوي (12 حرف على الأقل + أكتر من نوع حروف) |
   | `ADMIN_TOTP_SECRET` | المفتاح اللي طلع من `npm run totp` |
   | `SITE_URL` | `https://yourdomain.com` (دومينك النهائي على Cloudflare) |
   | `PROXY_SECRET` | سر طويل عشوائي (مثلًا 64 حرف hex) — **نفسه بالظبط في Cloudflare Pages** |
   | `ADMIN_VIA_PROXY` | `1` |
   | `DATA_DIR` | `/data` |
   | `MAX_UPLOAD_MB` | `90` (أقل من حد Cloudflare = 100 ميجا) |
   | `GOOGLE_SITE_VERIFICATION` | كود Search Console (اختياري) |
   | `DOWNLOAD_LOG_MAX` | `1000` (أقصى عدد عمليات في سجل التحميلات — اختياري) |
   | `CF_ACCESS_TEAM_DOMAIN` / `CF_ACCESS_AUD` | لو هتفعّل Cloudflare Access (اختياري لكن موصى به) |
4. من **Settings → Volumes** ضيف Volume واعمل Mount على `/data` (على Railway الفوليوم بيتطلب خطة مدفوعة/تجربة — لو مش متاح دلوقتي، أي استضافة Node بقرص دائم بتشتغل بنفس الطريقة). كل الداتا بتتخزن جوه `/data` على الـ Volume: `db.json` (الإعدادات والملفات)، `files/` (الملفات المرفوعة)، `shots/` (الصور)، و`downloads.json` (سجل التحميلات).
5. من **Settings → Networking → Generate Domain** هات رابط Railway. افتح `https://<railway-domain>/healthz` — لازم يرد `ok`. لاحظ إن `https://<railway-domain>/admin` هيرجّع 403 (مقفول على البروكسي).

### 2) تجهيز Cloudflare Pages (الواجهة + البروكسي)
**الطريقة الأسهل (من الداشبورد):**
1. Workers & Pages → **Create → Pages → Connect to Git** واختار نفس الريبو.
2. إعدادات البناء: Framework preset = `None`، Build command = **فاضي**، Build output directory = `public`.
3. بعد أول نشر: **Settings → Variables and Secrets** ضيف:
   - `BACKEND_URL` = `https://<railway-domain>` (من غير `/` في الآخر)
   - `PROXY_SECRET` = نفس السر اللي حطيته في Railway
   ويُفضّل يتسجلوا كـ **Secret** (Encrypt).
4. اعمل **Retry deployment** (أو Redeploy) عشان المتغيرات تتفعل.
5. **Custom domains → Set up a custom domain** وربّط دومينك (SSL تلقائي).

**أو من جهازك بـ Wrangler:**
```bash
npx wrangler pages deploy
```
(بيقرأ `wrangler.toml`: الاسم `mineworks` والمخرجات `public` والـ Functions من `functions/` — وبعد أول مرة حط `BACKEND_URL` و`PROXY_SECRET` من الداشبورد).

**للاختبار محليًا** (زي ما اتّعمل في التطوير):
```bash
# 1) السيرفر المحلي
# 2) انسخ .dev.vars.example → .dev.vars وحط فيه BACKEND_URL=http://127.0.0.1:3000 و PROXY_SECRET
npx wrangler pages dev public
```

### 3) إعدادات Cloudflare بعد النشر
1. SSL/TLS: **Full (strict)**، **Always Use HTTPS**، **Automatic HTTPS Rewrites**، **HSTS** (6 شهور على الأقل)، **Minimum TLS Version = 1.2**.
2. Security → WAF: فعّل **Managed Rules** و**Bot Fight Mode**، واعمل Rate limiting rule على `/admin/login` و`/admin/*` (مثلًا 10 طلبات/دقيقة لكل IP مع Block لمدة 10 دقايق).
3. **أقوى طبقة (موصى بها):** Zero Trust → Access → Applications → Self-hosted واستهدف `yourdomain.com/admin*` بسياسة إيميل واحد أو One-time PIN، وبعدها حط `CF_ACCESS_TEAM_DOMAIN` و`CF_ACCESS_AUD` في Railway. البروكسي بيمرّر هيدر `Cf-Access-Jwt-Assertion` للسيرفر فطبقة Access بتشتغل عادي. كده `/admin` بيعدّي من: Cloudflare Access → باسورد الأدمن → كود 2FA.
4. **تحقق سريع بعد النشر:**
   - `https://yourdomain.com/` يفتح بالعربي والإنجليزي وبـ HSTS وCSP.
   - `https://yourdomain.com/admin` يحوّل لصفحة الدخول، والدخول + كود 2FA يشتغل.
   - رفع ملف وصورة معرض ثم تحميلهم ثم حذفهم — كلهم لازم يشتغلوا من الدومين.
   - بعد التحميل: افتح `/admin` → **سجل التحميلات** وتأكد إن العملية ظهرت بالـ IP ونوع الجهاز والبلد والوقت.
   - `https://<railway-domain>/admin` يرجّع 403.
5. **ملحوظة الرفع:** أي طلب بيعدّي من Cloudflare ليه حد أقصى **100 ميجا** (Free/Pro)، 200 (Business)، 500 (Enterprise). عشان كده `MAX_UPLOAD_MB` على Railway خليه 90 تقريبًا.
6. **نسخ احتياطي:** خد Backup من الـ Volume على Railway بانتظام (فيه `db.json` و`files` و`shots` و`downloads.json`).

### بديل من غير Pages (لو حبيت تشغّل كل حاجة على سيرفر واحد)
شغّل Express على VPS/Render/Railway مع `NODE_ENV=production` و`ADMIN_PASSWORD` و`ADMIN_TOTP_SECRET` و`SITE_URL` و`DATA_DIR` على قرص دائم، ووصّله بـ Cloudflare Tunnel (`cloudflared`) أو Cloudflare Proxy عادي (مع قفل firewall السيرفر على IPs بتاعة Cloudflare + Authenticated Origin Pulls عشان محدش يزوّر `X-Forwarded-For` ويتخطى الـ rate limiting)، وسيب `PROXY_SECRET` و`ADMIN_VIA_PROXY` فاضيين.

### ملاحظات
- الجلسات وعدّادات الـ rate limiting متخزنة في ذاكرة السيرفر، فإعادة التشغيل بتطلّع الأدمن برّه (سجّل دخول تاني). شغّل نسخة واحدة من السيرفر (instance واحد)؛ لو هتشغّل أكتر من نسخة محتاج تخزين مشترك.
- راجع `data/db.json` بعد أي تعديل يدوي، ومتشاركوش مع حد.
- لو حصل 403 "انتهت صلاحية الصفحة" معناها توكن الحماية اتغيّر — ارجع افتح الصفحة من جديد.
- لو `npm run totp` طلع لك كود QR/رابط `otpauth://`، تقدر تحطه في أي تطبيق Authenticator يدعم الإضافة اليدوية بالمفتاح (Secret).
- ملفات `public/_routes.json` (بتحدد المسارات اللي بتعدّي على الـ Function) و`public/_headers` (هيدرز أمان للملفات الثابتة) و`functions/[[path]].js` (البروكسي) هي كل اللي محتاجاه Cloudflare Pages — متشيلهاش.
