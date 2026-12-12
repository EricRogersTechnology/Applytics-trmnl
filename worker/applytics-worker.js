// Applytics - Cloudflare Worker backend for the TRMNL plugin.
//
// TRMNL polls this Worker (POST) with a user's App Store Connect credentials
// (entered in the plugin's Form Fields). The Worker signs an ES256 JWT, pulls
// the daily Sales reports, and returns the merge variables the Applytics
// templates render. Credentials are never stored or logged; computed stats are
// cached in Workers KV (bind a namespace as APPLYTICS_KV) so polls stay fast and
// well under TRMNL's 10s timeout. The KV binding is required: a cold start needs more
// reports than one poll may fetch, so it has to pick up where the last poll stopped.
//
// Deploy: Cloudflare dashboard -> Workers & Pages -> Create Worker -> paste -> Deploy.

const ASC = 'https://api.appstoreconnect.apple.com/v1/salesReports';
const EMPTY = {
  has_data: false, updated_at: 'No data yet',
  app_name: '', app_icon: '', app_rating: '-', app_ratings_count: 0,
  downloads_day: 0, downloads_7d: 0, downloads_30d: 0, downloads_total: 0,
  updates_day: 0, updates_7d: 0, updates_30d: 0, updates_total: 0,
  revenue_day: '0.00', revenue_7d: '0.00', revenue_30d: '0.00', revenue_total: '0.00',
  currency: 'USD', apps: [],
};

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.method === 'GET' && !url.search) {
      return json({ ok: true, service: 'applytics-worker', kv: !!(env && (env.APPLYTICS_KV || env.KV)), version: '2026-12-12',
        usage: 'POST {key_id, issuer_id, private_key, vendor_number, app_store_url?}' });
    }
    try {
      const cfg = await readConfig(request);
      for (const k of ['key_id', 'issuer_id', 'private_key', 'vendor_number']) {
        if (!cfg[k]) return json({ ...EMPTY, updated_at: 'Setup needed', error: `Missing ${k}` });
      }
      // Compute the stats, but never let a slow poll cross TRMNL's 10s timeout (what
      // flips the plugin to "degraded"). Apple's reports persist in Workers KV, so a cold
      // start fills up over a few polls and every poll after that is fast. Until every
      // report a total needs is in hand we answer with the last complete result, or
      // "Warming up..." -- never with a partial (too low) number. (The edge Cache API is
      // a no-op on *.workers.dev, which is why this uses KV, not caches.default.)
      const store = makeStore(env);
      if (!store.ok) return json({ ...EMPTY, updated_at: 'Setup needed', error: 'Bind a KV namespace as APPLYTICS_KV' });
      const S = await openSession(cfg, store);
      const work = fetchAppStore(cfg, S);
      if (ctx && ctx.waitUntil) ctx.waitUntil(work.catch(() => {})); // keep warming KV even if we bail
      const raced = await Promise.race([work, new Promise((r) => setTimeout(() => r(null), 8000))]);
      if (raced) return json(raced);
      // S.authed: Apple accepted this key on this poll, so the caller may see stored results.
      const last = S.authed ? await S.store.get(S.lastKey) : null;
      return json(last || { ...EMPTY, updated_at: 'Warming up...' });
    } catch (e) {
      return json({ ...EMPTY, updated_at: 'Error', error: String((e && e.message) || e) });
    }
  },
};

// Storage layer: Workers KV if a namespace is bound as APPLYTICS_KV (persists
// across polls and data centers, and works on *.workers.dev), else a no-op.
// Values are JSON; ttl is in seconds.
function makeStore(env) {
  const kv = env && (env.APPLYTICS_KV || env.KV); // accept either binding name
  if (kv) return {
    ok: true,
    get: (k) => kv.get(k, 'json').catch(() => null),
    put: (k, v, ttl) => kv.put(k, JSON.stringify(v), ttl ? { expirationTtl: ttl } : undefined).catch(() => {}),
  };
  return { ok: false, get: async () => null, put: async () => {} };
}

const json = (o) => new Response(JSON.stringify(o),
  { headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });

async function readConfig(request) {
  let c = {};
  if (request.method === 'POST') {
    const body = await request.text();
    try { c = JSON.parse(body); }
    catch {
      try { c = JSON.parse(body.replace(/\r?\n/g, "\\n")); } // tolerate a multi-line .p8 inside the JSON body
      catch { c = Object.fromEntries(new URLSearchParams(body)); }
    }
  }
  for (const [k, v] of new URL(request.url).searchParams) if (c[k] === undefined) c[k] = v;
  const pick = (...ks) => ks.map((k) => c[k]).find((v) => v != null && v !== '');
  return {
    key_id: pick('key_id', 'asc_key_id'),
    issuer_id: pick('issuer_id', 'asc_issuer_id'),
    private_key: String(pick('private_key', 'asc_private_key') || '').replace(/\\n/g, '\n').trim(),
    vendor_number: pick('vendor_number', 'asc_vendor_number'),
    // One field may hold several vendor numbers (comma/space separated) -- e.g. an LLC
    // switch, where the new number has the recent sales and the old one the history.
    vendor_numbers: String(pick('vendor_number', 'asc_vendor_number') || '').split(/[\s,]+/).map((s) => s.trim()).filter(Boolean),
    app_store_url: pick('app_store_url', 'asc_app_url') || '',
    app_icon_url: pick('app_icon_url', 'icon') || '',
  };
}

// --- ES256 JWT via Web Crypto ---
const b64urlBytes = (buf) => {
  let s = ''; const b = new Uint8Array(buf);
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
};
const b64urlStr = (s) => btoa(unescape(encodeURIComponent(s)))
  .replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
function pemToDer(pem) {
  const b = atob(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''));
  const u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
  return u.buffer;
}
async function signToken(keyId, issuerId, pem) {
  const key = await crypto.subtle.importKey('pkcs8', pemToDer(pem),
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const header = b64urlStr(JSON.stringify({ alg: 'ES256', kid: keyId, typ: 'JWT' }));
  const now = Math.floor(Date.now() / 1000);
  const payload = b64urlStr(JSON.stringify({ iss: issuerId, iat: now, exp: now + 1100, aud: 'appstoreconnect-v1' }));
  const si = `${header}.${payload}`;
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(si));
  return `${si}.${b64urlBytes(sig)}`;
}

// --- reports ---
// Returns parsed rows, [] when Apple says nothing sold (or the period is past its
// retention), or null when the report isn't available. "No sales" and "not available"
// are both HTTP 404 -- only the error detail tells them apart.
async function getReport(token, vendor, frequency, date) {
  const qs = new URLSearchParams({
    'filter[frequency]': frequency, 'filter[reportType]': 'SALES', 'filter[reportSubType]': 'SUMMARY',
    'filter[version]': '1_0', 'filter[vendorNumber]': vendor, 'filter[reportDate]': date,
  });
  const r = await fetch(`${ASC}?${qs}`, { headers: { Authorization: `Bearer ${token}`, Accept: 'application/a-gzip' } });
  if (r.status === 200) return parseTSV(await new Response(r.body.pipeThrough(new DecompressionStream('gzip'))).text());
  let detail = ''; try { detail = await r.text(); } catch (e) {}
  if (r.status !== 401 && r.status !== 403 && /no longer available/i.test(detail)) return [];
  if (r.status === 404) return /no sales/i.test(detail) ? [] : null;
  const err = new Error(`Apple HTTP ${r.status}`); err.status = r.status;
  throw err;
}
function parseTSV(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim());
  if (!lines.length) return [];
  const h = lines[0].split('\t');
  return lines.slice(1).map((line) => { const c = line.split('\t'); const row = {}; h.forEach((k, i) => { row[k] = c[i]; }); return row; });
}
// App Store Connect "Product Type Identifier" codes, matched by prefix (same rule as
// Orbit's App Sales): 1*, F1* = first-time downloads and bundles; 7*, F7* = updates;
// IA*, FI* = in-app purchases. Re-downloads (3, 3F), restored purchases (IA3) and
// unknown codes count as neither downloads nor updates.
const ptClass = (pt) => {
  pt = (pt || '').toUpperCase().trim();
  if (pt.startsWith('IA3')) return '';
  if (/^(IA|FI)/.test(pt)) return 'iap';
  if (/^F?7/.test(pt)) return 'up';
  if (/^F?1/.test(pt)) return 'dl';
  return '';
};
const cell = (r, k) => (r[k] || '').trim();
// App SKU -> Apple ID. An in-app purchase's Parent Identifier is its app's SKU, and the
// app itself may have no row in that same report, so this is built from ALL reports.
function learnSkus(rows, skuToId) {
  for (const r of rows) {
    const id = cell(r, 'Apple Identifier'), sku = cell(r, 'SKU');
    if (id && sku && !cell(r, 'Parent Identifier')) skuToId[sku] = id;
  }
}
const addMoney = (to, from) => { for (const k in from) to[k] = (to[k] || 0) + from[k]; return to; };
const newTotal = () => ({ dl: 0, up: 0, cur: {}, apps: {} });
function aggregate(rows, appFilter, skuToId, out = newTotal()) {
  for (const r of rows) {
    const parentSku = cell(r, 'Parent Identifier');
    const appId = parentSku ? (skuToId[parentSku] || parentSku) : cell(r, 'Apple Identifier'); // IAP -> parent app
    if (appFilter && appId !== appFilter) continue;
    const units = parseInt(r['Units'] || '0', 10) || 0;                          // negative = refund
    const proceeds = (parseFloat(r['Developer Proceeds'] || '0') || 0) * units;  // the column is per unit
    const c = cell(r, 'Currency of Proceeds').toUpperCase() || 'USD';
    const cls = ptClass(r['Product Type Identifier']);
    if (cls === 'dl') out.dl += units;
    else if (cls === 'up') out.up += units;
    addMoney(out.cur, { [c]: proceeds });      // one total per currency, converted at the end
    if (!appId) continue;
    const app = out.apps[appId] = out.apps[appId] || { name: '', downloads: 0, cur: {} };
    if (!parentSku && cell(r, 'Title')) app.name = cell(r, 'Title');
    if (cls === 'dl') app.downloads += units;
    addMoney(app.cur, { [c]: proceeds });
  }
  return out;
}
const money = (n) => n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const DAY = 86400000;
const ymd = (ms) => new Date(ms).toISOString().slice(0, 10);
const shiftDay = (d, n) => ymd(Date.parse(d + 'T00:00:00Z') + n * DAY);
// Apple's report days are Pacific Time. Counting back from the UTC date pointed at a
// day that hadn't finished yet every afternoon and evening (Pacific).
function pacificNow() {
  const p = {};
  for (const { type, value } of new Intl.DateTimeFormat('en-US', { timeZone: 'America/Los_Angeles', hourCycle: 'h23',
    year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit' }).formatToParts(new Date())) p[type] = value;
  return { date: `${p.year}-${p.month}-${p.day}`, hour: Number(p.hour) };
}

// iTunes app metadata (icon + rating). Apple blocks this from datacenter IPs
// with a hard 403, so retrying doesn't help -- try once, then the icon falls
// back to the optional app_icon_url form field.
async function lookupITunes(id) {
  for (let i = 0; i < 1; i++) {
    try {
      const r = await fetch(`https://itunes.apple.com/lookup?id=${id}&country=us`, {
        headers: { 'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15', 'Accept': 'application/json' },
      });
      if (r.ok) { const j = await r.json(); return (j.results && j.results[0]) || null; }
    } catch (e) {}
  }
  return null;
}

// Exchange rates for one base currency from frankfurter.dev. Its v2 API also covers the
// currencies Apple pays in that the ECB doesn't publish (TWD, AED, SAR, CLP...), which v1
// leaves out. Kept in KV for 12h, with the last known rates as a fallback.
async function fxRates(base, needed, store) {
  const covers = (r) => r && needed.every((c) => c === base || r[c]);
  const saved = await store.get(`fx:${base}`);
  if (saved && Date.now() - saved.at < 43200000 && covers(saved.rates)) return saved.rates;
  const rates = { ...((saved && saved.rates) || {}) };
  try {
    const r = await fetch(`https://api.frankfurter.dev/v2/rates?base=${base}&quotes=${needed.filter((c) => c !== base).join(',')}`);
    if (r.ok) for (const x of await r.json()) rates[x.quote] = x.rate;
  } catch (e) {}
  if (covers(rates)) await store.put(`fx:${base}`, { at: Date.now(), rates }, 2592000);
  return rates;
}
function toBase(byCur, base, rates) {
  let sum = 0;
  for (const k in byCur) sum += k === base ? byCur[k] : (rates[k] ? byCur[k] / rates[k] : 0); // rates[k] = base->k
  return sum;
}

// --- one poll's state ---
// Stored reports are filed under a hash of the Issuer ID, and are only ever returned
// after Apple has accepted the caller's key on this same poll (see S.authed / S.fatal).
async function openSession(cfg, store) {
  const token = await signToken(cfg.key_id, cfg.issuer_id, cfg.private_key);
  const vendors = [...new Set(cfg.vendor_numbers)];
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(cfg.issuer_id).trim())));
  const scope = [...hash.slice(0, 12)].map((b) => b.toString(16).padStart(2, '0')).join('');
  const m = String(cfg.app_store_url || '').match(/id(\d+)/);
  const appFilter = m ? m[1] : null;
  const view = `${scope}:${vendors.join('+')}:${appFilter || 'all'}`;
  return { token, vendors, store, scope, appFilter, lastKey: `last2:${view}`, histKey: `hist2:${view}`,
    budget: 40,        // Apple fetches per poll, under Cloudflare's 50-subrequest limit; KV fills the rest next poll
    authed: false, fatal: null, lastError: null, memo: new Map() };
}

// One report for one vendor: rows | [] (nothing sold) | null (not available) | undefined (couldn't get it this poll).
// `settled` = old enough that Apple won't change it, so it can be stored.
async function vendorReport(S, vendor, frequency, date, settled) {
  const key = `rep2:${S.scope}:${vendor}:${frequency}:${date}`;
  if (settled) {
    const c = await S.store.get(key);
    if (c) return c.rows;
  }
  for (let attempt = 0; attempt < 2; attempt++) {
    if (S.budget <= 0 || S.fatal) return undefined;
    S.budget--;
    try {
      const rows = await getReport(S.token, vendor, frequency, date);
      S.authed = true;
      // "Not available" for a long-finished period (e.g. a retired vendor number) is stored too, or it
      // would be asked for again on every poll and use up the fetch budget.
      if (settled) await S.store.put(key, { rows }, rows === null && frequency === 'DAILY' && date > shiftDay(pacificNow().date, -10) ? 86400 : 3456000);
      return rows;
    } catch (e) {
      S.lastError = e;
      if (e.status >= 400 && e.status < 500 && e.status !== 429) { S.fatal = e; return undefined; } // bad key / vendor number
      if (attempt === 0) await new Promise((r) => setTimeout(r, 500)); // rate limit, Apple hiccup, network: one retry
    }
  }
  return undefined;
}

// One report added up across every vendor number -> { state, rows }, where state is
// 'report' | 'none' (nothing sold) | 'pending' (not available) | 'missing' (try again next poll).
// Once one vendor has a real report, another that says "not available" is a retired number
// (the old individual account after moving to an LLC): count the day, don't throw it away.
function report(S, frequency, date, settled) {
  const id = `${frequency}:${date}`;
  if (!S.memo.has(id)) S.memo.set(id, (async () => {
    const parts = await Promise.all(S.vendors.map((v) => vendorReport(S, v, frequency, date, settled)));
    if (parts.some((p) => p === undefined)) return { state: 'missing', rows: [] };
    const rows = [].concat(...parts.filter(Boolean));
    return { state: rows.length ? 'report' : parts.includes(null) ? 'pending' : 'none', rows };
  })());
  return S.memo.get(id);
}

// Everything before the current month (YYYY-MM): this year's earlier months from MONTHLY reports
// and up to ten past years from YEARLY ones. Returns { rows, complete }.
async function loadHistory(S, month, dayReport) {
  const year = Number(month.slice(0, 4)), mo = Number(month.slice(5));
  const out = { rows: [], complete: true };
  const take = (r) => { if (r.state === 'missing') out.complete = false; else out.rows.push(...r.rows); };
  const monthsOf = (y, n) => Array.from({ length: n }, (_, i) => `${y}-${String(n - i).padStart(2, '0')}`); // newest first
  const sumMonths = (months) => Promise.all(months.map(async (m, i) => {
    const justEnded = i === 0;
    const r = await report(S, 'MONTHLY', m, !justEnded);
    if (!justEnded || r.state !== 'pending') return take(r);
    // Last month's MONTHLY report takes ~5 days to appear; until then add up its days.
    const n = new Date(Date.UTC(Number(m.slice(0, 4)), Number(m.slice(5)), 0)).getUTCDate();
    const days = await Promise.all(Array.from({ length: n }, (_, k) => dayReport(`${m}-${String(k + 1).padStart(2, '0')}`)));
    days.forEach(take);
  }));
  await sumMonths(monthsOf(year, mo - 1));
  await Promise.all(Array.from({ length: 10 }, (_, i) => year - 1 - i).map(async (y, i) => {
    const lastYearInJanuary = i === 0 && mo === 1; // its YEARLY report takes ~6 days; use its months until then
    const r = await report(S, 'YEARLY', String(y), !lastYearInJanuary);
    if (lastYearInJanuary && r.state === 'pending') await sumMonths(monthsOf(y, 12));
    else take(r);
  }));
  return out;
}

async function fetchAppStore(cfg, S) {
  const { store, appFilter } = S;
  // Not everything could be read this poll: show the last complete result rather than a low number.
  const incomplete = async () => {
    if (S.fatal) throw S.fatal;
    if (!S.authed) throw S.lastError || new Error('Could not reach Apple');
    return (await store.get(S.lastKey)) || { ...EMPTY, updated_at: 'Warming up...' };
  };

  // --- daily reports: the newest possible day is yesterday, Pacific ---
  const now = pacificNow();
  const FRESH = 3; // the newest 3 days are always re-read (Apple can still restate them)
  const freshFrom = shiftDay(now.date, -FRESH);
  const dayReport = (d) => report(S, 'DAILY', d, d < freshFrom);
  const recent = Array.from({ length: 36 }, (_, i) => shiftDay(now.date, -1 - i)); // 7-day search + a 30-day window
  const days = {};
  await Promise.all(recent.map(async (d) => { days[d] = await dayReport(d); }));
  if (S.fatal || !S.authed) return incomplete();

  // The newest day Apple has reported on: a report, or a believable "no sales" (reports are out
  // by 8 AM Pacific the next day; before that, "no sales" may only mean "not yet").
  let latest = null;
  for (let i = 0; i < 7 && !latest; i++) {
    const { state } = days[recent[i]];
    if (state === 'missing') return incomplete();
    if (state === 'report' || (state === 'none' && (i > 0 || now.hour >= 8))) latest = recent[i];
  }
  if (!latest) return { ...EMPTY };

  // --- history (cached 6h) ---
  const month = latest.slice(0, 7);
  const skuToId = {};
  for (const d in days) learnSkus(days[d].rows, skuToId);
  const histKey = `${S.histKey}:${month}`;
  let hist = await store.get(histKey);
  if (!hist) {
    const h = await loadHistory(S, month, dayReport);
    if (!h.complete) return incomplete();
    const skus = {}; learnSkus(h.rows, skus);
    const { dl, up, cur } = aggregate(h.rows, appFilter, { ...skus, ...skuToId });
    hist = { dl, up, cur, skus };
    await store.put(histKey, hist, 21600);
  }
  const skus = { ...hist.skus, ...skuToId };

  // --- windows, all ending on the latest reported day ---
  const win = (dates) => dates.reduce((t, d) => aggregate(days[d].rows, appFilter, skus, t), newTotal());
  const back = (n) => Array.from({ length: n }, (_, i) => shiftDay(latest, -i));
  const monthDays = back(Number(latest.slice(8)));
  if ([...back(30), ...monthDays].some((d) => days[d].state === 'missing')) return incomplete();
  const t = win(back(1)), w7 = win(back(7)), w30 = win(back(30)), life = win(monthDays);
  life.dl += hist.dl; life.up += hist.up; addMoney(life.cur, hist.cur);

  // --- money: one display currency, USD whenever there is more than one ---
  const used = [...new Set([t, w7, w30, life].flatMap((x) => Object.keys(x.cur).filter((c) => Math.abs(x.cur[c]) >= 0.005)))];
  const baseCur = used.length === 1 ? used[0] : 'USD';
  const rates = used.length > 1 ? await fxRates(baseCur, used, store) : {};
  const cash = (cur) => money(toBase(cur, baseCur, rates));

  const ranked = Object.entries(w30.apps).sort((a, b) => b[1].downloads - a[1].downloads).slice(0, 6);
  const meta = {};
  await Promise.all(ranked.map(async ([id]) => {
    const x = /^\d+$/.test(id) ? await lookupITunes(id) : null;
    if (x) {
      meta[id] = {
        r: (x.averageUserRating != null) ? Number(x.averageUserRating).toFixed(1) : "-",
        c: x.userRatingCount || 0,
        icon: x.artworkUrl512 || x.artworkUrl100 || "",
        name: (x.trackName || "").trim(),
      };
    }
  }));
  const apps = ranked.map(([id, a]) => ({
    name: (meta[id] && meta[id].name) || a.name || id,
    icon: (meta[id] && meta[id].icon) || "",
    downloads_30d: a.downloads, revenue_30d: cash(a.cur),
    rating: (meta[id] && meta[id].r) || "-", ratings_count: (meta[id] && meta[id].c) || 0,
  }));
  const primary = apps[0] || { name: "", icon: "", rating: "-", ratings_count: 0 };
  // No featured app (app_store_url unset) and several apps -> the header shows a
  // combined "All Apps" view; the totals are summed and the full layout lists each
  // app. With a featured app, the header is that one app as before.
  const multi = !appFilter && apps.length > 1;
  const result = {
    has_data: true, updated_at: latest,
    app_name: multi ? 'All Apps' : primary.name,
    app_icon: multi ? '' : (cfg.app_icon_url || primary.icon),
    app_rating: multi ? '-' : primary.rating,
    app_ratings_count: multi ? 0 : primary.ratings_count,
    app_count: apps.length,
    downloads_day: t.dl, downloads_7d: w7.dl, downloads_30d: w30.dl, downloads_total: life.dl,
    updates_day: t.up, updates_7d: w7.up, updates_30d: w30.up, updates_total: life.up,
    revenue_day: cash(t.cur), revenue_7d: cash(w7.cur), revenue_30d: cash(w30.cur), revenue_total: cash(life.cur),
    currency: baseCur, apps,
  };
  await store.put(S.lastKey, result, 259200); // shown if a later poll can't finish; expires after 3 days
  return result;
}
