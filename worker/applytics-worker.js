// Applytics - Cloudflare Worker backend for the TRMNL plugin.
//
// TRMNL polls this Worker (POST) with a user's App Store Connect credentials
// (entered in the plugin's Form Fields). The Worker signs an ES256 JWT, pulls
// the daily Sales reports, and returns the merge variables the Applytics
// templates render. Credentials are never stored or logged; computed stats are
// cached in Workers KV (bind a namespace as APPLYTICS_KV) so polls stay fast and
// well under TRMNL's 10s timeout. Without KV it still works, recomputing each poll.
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
      return json({ ok: true, service: 'applytics-worker', kv: !!(env && env.APPLYTICS_KV),
        usage: 'POST {key_id, issuer_id, private_key, vendor_number, app_store_url?}' });
    }
    try {
      const cfg = await readConfig(request);
      for (const k of ['key_id', 'issuer_id', 'private_key', 'vendor_number']) {
        if (!cfg[k]) return json({ ...EMPTY, updated_at: 'Setup needed', error: `Missing ${k}` });
      }
      // Compute the stats, but never let a slow poll cross TRMNL's 10s timeout
      // (what flips the plugin to "degraded"). Results persist in Workers KV, so
      // after the first poll every poll is fast. If the work still runs long -- a
      // cold KV cache -- answer "Warming up..." and let it finish in the background;
      // KV persists, so the next poll is fast and shows data. (The edge Cache API is
      // a no-op on *.workers.dev, which is why this uses KV, not caches.default.)
      const store = makeStore(env);
      const work = fetchAppStore(cfg, store);
      if (ctx && ctx.waitUntil) ctx.waitUntil(work.catch(() => {})); // let it finish warming KV even if we bail
      const raced = await Promise.race([
        work.then((data) => ({ data })),
        new Promise((r) => setTimeout(() => r(null), 8000)),
      ]);
      if (raced) return json(raced.data);
      return json({ ...EMPTY, updated_at: 'Warming up...' });
    } catch (e) {
      return json({ ...EMPTY, updated_at: 'Error', error: String((e && e.message) || e) });
    }
  },
};

// Storage layer: Workers KV if a namespace is bound as APPLYTICS_KV (persists
// across polls and data centers, and works on *.workers.dev), else a no-op that
// just makes every poll recompute. Values are JSON; ttl is in seconds.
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
// Returns parsed rows, [] for a real "no sales" day (a true zero), or null when the
// report just isn't published yet. Both of those are HTTP 404 -- told apart by the
// error detail ("There were no sales..." = zero; anything else = pending).
async function getReport(token, vendor, frequency, date) {
  const qs = new URLSearchParams({
    'filter[frequency]': frequency, 'filter[reportType]': 'SALES', 'filter[reportSubType]': 'SUMMARY',
    'filter[version]': '1_0', 'filter[vendorNumber]': vendor, 'filter[reportDate]': date,
  });
  const r = await fetch(`${ASC}?${qs}`, { headers: { Authorization: `Bearer ${token}`, Accept: 'application/a-gzip' } });
  if (r.status === 200) return parseTSV(await new Response(r.body.pipeThrough(new DecompressionStream('gzip'))).text());
  if (r.status === 404) { let d = ''; try { d = await r.text(); } catch (e) {} return /no sales/i.test(d) ? [] : null; }
  throw new Error(`Apple HTTP ${r.status}`);
}
function parseTSV(text) {
  const lines = text.split('\n').filter((l) => l.trim());
  if (!lines.length) return [];
  const h = lines[0].split('\t');
  return lines.slice(1).map((line) => { const c = line.split('\t'); const row = {}; h.forEach((k, i) => { row[k] = c[i]; }); return row; });
}
// Exact App Store Connect "Product Type Identifier" codes (see the asc-sales-rules note).
const DOWNLOAD_TYPES = new Set(['1', '1F', '1T', '1E', '1EP', '1EU', 'F1', '1-B', 'F1-B']); // first-time installs + bundles
const UPDATE_TYPES = new Set(['7', '7F', '7T', 'F7']);                                       // app updates (never a download)
const IAP_TYPES = new Set(['IA1', 'IA1-M', 'IA9', 'IA9-M', 'IAY', 'IAY-M', 'FI1']);          // in-app purchases
// Re-downloads (3, 3F) and restored IAP (IA3) are deliberately counted as neither.
const ptClass = (pt) => { pt = (pt || '').toUpperCase().trim(); return DOWNLOAD_TYPES.has(pt) ? 'dl' : UPDATE_TYPES.has(pt) ? 'up' : IAP_TYPES.has(pt) ? 'iap' : ''; };
function aggregate(rows, appFilter, appSku) {
  rows = rows || [];
  // App SKU -> Apple ID (top-level rows have no Parent Identifier), so in-app
  // purchases -- whose Parent Identifier is the parent app's SKU -- roll up to it.
  const skuToId = {};
  for (const r of rows) {
    const id = (r['Apple Identifier'] || '').trim();
    const sku = (r['SKU'] || '').trim();
    if (id && sku && !(r['Parent Identifier'] || '').trim()) skuToId[sku] = id;
  }
  let downloads = 0, updates = 0; const cur = {}; const apps = {};
  for (const r of rows) {
    const id = (r['Apple Identifier'] || '').trim();
    const parentSku = (r['Parent Identifier'] || '').trim();
    // Keep the app's own rows AND its in-app purchases (Parent Identifier == app SKU).
    if (appFilter && id !== appFilter && parentSku !== appSku) continue;
    const units = parseInt(r['Units'] || '0', 10) || 0;
    const proceeds = (parseFloat(r['Developer Proceeds'] || '0') || 0) * units;
    const c = (r['Currency of Proceeds'] || 'USD').trim() || 'USD';
    const cls = ptClass(r['Product Type Identifier']); // 'dl' | 'up' | 'iap' | '' (re-download/restored -> skip)
    if (cls === 'dl') downloads += units;      // first-time installs + bundles
    else if (cls === 'up') updates += units;   // app updates
    cur[c] = (cur[c] || 0) + proceeds;         // proceeds per currency (paid installs + IAP carry it)
    const appId = parentSku ? (skuToId[parentSku] || appFilter || id) : id; // IAP -> parent app
    if (appId) {
      apps[appId] = apps[appId] || { name: '', downloads: 0, revenue: 0 };
      if (!parentSku && (r['Title'] || '').trim()) apps[appId].name = (r['Title'] || '').trim();
      if (cls === 'dl') apps[appId].downloads += units;
      apps[appId].revenue += proceeds;
    }
  }
  return { downloads, updates, cur, apps };
}
const money = (n) => n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const ymd = (ms) => new Date(ms).toISOString().slice(0, 10);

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

// Convert a { currency: amount } map into one base currency via free ECB rates.
async function fxRates(base) {
  try {
    const r = await fetch(`https://api.frankfurter.app/latest?base=${base}`);
    if (r.ok) { const j = await r.json(); return j.rates || null; }
  } catch (e) {}
  return null;
}
function toBase(byCur, base, rates) {
  let sum = 0;
  for (const k in byCur) {
    if (k === base) sum += byCur[k];
    else if (rates && rates[k]) sum += byCur[k] / rates[k]; // rates[k] = base->k
  }
  return sum;
}

async function computeLifetime(token, vendors, appFilter, appSku, byDate, latest, primaryMeta, budget) {
  const endD = new Date(latest + 'T00:00:00Z');
  const ey = endD.getUTCFullYear(), em = endD.getUTCMonth() + 1;
  const relY = (primaryMeta && primaryMeta.releaseDate) ? new Date(primaryMeta.releaseDate).getUTCFullYear() : 0;
  const startY = relY ? Math.max(relY, ey - 6) : ey - 3;
  const periods = [];
  for (let y = startY; y < ey; y++) periods.push(['YEARLY', String(y)]);
  for (let mo = 1; mo < em; mo++) periods.push(['MONTHLY', `${ey}-${String(mo).padStart(2, '0')}`]);
  let complete = true;
  const hist = await Promise.all(periods.slice(-12).map(async ([f, d]) => {
    const parts = await Promise.all(vendors.map(async (vn) => {
      if (budget.n <= 0) { complete = false; return null; } // out of fetch budget -> don't cache a partial
      budget.n--;
      try { return await getReport(token, vn, f, d); } catch (e) { return null; }
    }));
    const arrs = parts.filter((x) => Array.isArray(x)); // definitive (rows or real zero)
    return arrs.length ? [].concat(...arrs) : null;
  }));
  let dl = 0, up = 0; const cur = {};
  const add = (a) => { dl += a.downloads; up += a.updates; for (const k in a.cur) cur[k] = (cur[k] || 0) + a.cur[k]; };
  for (const rows of hist) if (rows) add(aggregate(rows, appFilter, appSku));
  const cmPrefix = `${ey}-${String(em).padStart(2, '0')}`;
  for (const dd in byDate) if (dd.startsWith(cmPrefix)) add(byDate[dd]);
  return { dl, up, cur, complete };
}

async function fetchAppStore(cfg, store) {
  const token = await signToken(cfg.key_id, cfg.issuer_id, cfg.private_key);
  const vendors = cfg.vendor_numbers.length ? cfg.vendor_numbers : [cfg.vendor_number];
  let appFilter = null;
  if (cfg.app_store_url) { const m = String(cfg.app_store_url).match(/id(\d+)/); if (m) appFilter = m[1]; }
  const primaryMeta = appFilter ? await lookupITunes(appFilter) : null;
  const day = 86400000, today = Date.now();
  const dates = []; for (let o = 1; o <= 32; o++) dates.push(ymd(today - o * day));
  // Finalized daily reports never change, so cache each (vendor, day) in KV and only
  // hit Apple for the newest few (still settling) plus cache misses. When the account
  // spans several vendor numbers (e.g. an LLC switch) we query ALL of them and sum --
  // the old number holds the history, the new one has the recent days.
  const dayKey = (vn, d) => `day:${vn}:${d}`;
  const FRESH = 3;          // always re-fetch the newest 3 days (Apple can still restate them)
  const budget = { n: 40 }; // cap Apple fetches/poll under Cloudflare's 50-subrequest limit; KV fills the rest next poll
  const toStore = [];
  const results = await Promise.all(dates.map(async (d, idx) => {
    const recent = idx < FRESH;
    const perVendor = await Promise.all(vendors.map(async (vn) => {
      if (!recent) {
        const cd = await store.get(dayKey(vn, d));            // array/[] (cached report) or null (miss)
        if (cd != null) return Array.isArray(cd) ? cd : [];  // tolerate the old {none:true} sentinel as a zero
      }
      if (budget.n <= 0) return undefined;                   // out of budget -> leave for a later poll
      budget.n--;
      try {
        const rows = await getReport(token, vn, 'DAILY', d);  // array | [] (zero) | null (pending)
        if (!recent && rows != null) toStore.push([dayKey(vn, d), rows]); // cache definitive days only
        return rows;
      } catch (e) { return { err: String(e.message || e) }; }
    }));
    const arrs = perVendor.filter((x) => Array.isArray(x));   // definitive (rows or real zero)
    if (arrs.length === vendors.length) return { date: d, rows: [].concat(...arrs) };
    const err = perVendor.find((x) => x && x.err);
    if (err && !arrs.length) return { date: d, err: err.err };
    return { date: d, rows: null };                           // pending / partial / budget-skipped -> skip this poll
  }));
  await Promise.all(toStore.map(([k, rows]) => store.put(k, rows, 3456000))); // rows is an array ([] = a real zero day)
  const errs = results.filter((r) => r.err);
  if (errs.length === dates.length) throw new Error(errs[0].err); // likely auth/crypto
  let appSku = '';
  if (appFilter) {
    for (const rr of results) {
      if (!rr.rows) continue;
      const hit = rr.rows.find((r) => (r['Apple Identifier'] || '').trim() === appFilter && (r['SKU'] || '').trim());
      if (hit) { appSku = (hit['SKU'] || '').trim(); break; }
    }
  }
  const byDate = {};
  for (const r of results) if (r.rows) byDate[r.date] = aggregate(r.rows, appFilter, appSku);
  const have = Object.keys(byDate).sort();
  if (!have.length) return { ...EMPTY };
  const latest = have[have.length - 1];
  const end = new Date(latest + 'T00:00:00Z').getTime();
  const win = (n) => { let dl = 0, up = 0; const cur = {}; for (let i = 0; i < n; i++) { const dd = ymd(end - i * day); const a = byDate[dd]; if (a) { dl += a.downloads; up += a.updates; for (const k in a.cur) cur[k] = (cur[k] || 0) + a.cur[k]; } } return { dl, up, cur }; };
  const t = win(1), w7 = win(7), w30 = win(30);
  // --- all-time: cached in KV for 6h, recomputed here only when cold. ---
  let lifeDl = w30.dl, lifeUp = w30.up, lifeCur = { ...w30.cur }; // floor if history is unavailable
  const ltKey = `lt:${vendors.join('+')}:${appFilter || 'all'}`;
  let ltFresh = false;
  const ltCached = await store.get(ltKey);
  if (ltCached) { lifeDl = ltCached.dl || 0; lifeUp = ltCached.up || 0; lifeCur = ltCached.cur || {}; ltFresh = true; }
  if (!ltFresh) { // not cached (6h TTL) -- recompute; only cache it if the fetch budget let it finish
    try {
      const fresh = await computeLifetime(token, vendors, appFilter, appSku, byDate, latest, primaryMeta, budget);
      lifeDl = fresh.dl; lifeUp = fresh.up; lifeCur = fresh.cur;
      if (fresh.complete) await store.put(ltKey, { dl: fresh.dl, up: fresh.up, cur: fresh.cur }, 21600);
    } catch (e) {}
  }
  const baseCur = Object.keys(lifeCur).sort((a, b) => lifeCur[b] - lifeCur[a])[0]
    || Object.keys(w30.cur).sort((a, b) => w30.cur[b] - w30.cur[a])[0] || 'USD';
  const allCurs = new Set([...Object.keys(t.cur), ...Object.keys(w7.cur), ...Object.keys(w30.cur), ...Object.keys(lifeCur)]);
  const rates = allCurs.size > 1 ? await fxRates(baseCur) : null;
  const tRev = toBase(t.cur, baseCur, rates), w7Rev = toBase(w7.cur, baseCur, rates), w30Rev = toBase(w30.cur, baseCur, rates), lifeRev = toBase(lifeCur, baseCur, rates);
  const at = {};
  for (let i = 0; i < 30; i++) { const dd = ymd(end - i * day); const a = byDate[dd]; if (!a) continue;
    for (const [id, info] of Object.entries(a.apps)) { at[id] = at[id] || { name: info.name, downloads: 0, revenue: 0 }; if (info.name) at[id].name = info.name; at[id].downloads += info.downloads; at[id].revenue += info.revenue; } }
  const ranked = Object.entries(at).sort((a, b) => b[1].downloads - a[1].downloads).slice(0, 6);
  const meta = {};
  await Promise.all(ranked.map(async ([id]) => {
    const x = (appFilter && id === appFilter) ? primaryMeta : await lookupITunes(id);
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
    name: (meta[id] && meta[id].name) || a.name,
    icon: (meta[id] && meta[id].icon) || "",
    downloads_30d: a.downloads, revenue_30d: money(a.revenue),
    rating: (meta[id] && meta[id].r) || "-", ratings_count: (meta[id] && meta[id].c) || 0,
  }));
  const primary = apps[0] || { name: "", icon: "", rating: "-", ratings_count: 0 };
  // No featured app (app_store_url unset) and several apps -> the header shows a
  // combined "All Apps" view; the totals are summed and the full layout lists each
  // app. With a featured app, the header is that one app as before.
  const multi = !appFilter && apps.length > 1;
  return {
    has_data: true, updated_at: latest,
    app_name: multi ? 'All Apps' : primary.name,
    app_icon: multi ? '' : (cfg.app_icon_url || primary.icon),
    app_rating: multi ? '-' : primary.rating,
    app_ratings_count: multi ? 0 : primary.ratings_count,
    app_count: apps.length,
    downloads_day: t.dl, downloads_7d: w7.dl, downloads_30d: w30.dl, downloads_total: lifeDl,
    updates_day: t.up, updates_7d: w7.up, updates_30d: w30.up, updates_total: lifeUp,
    revenue_day: money(tRev), revenue_7d: money(w7Rev), revenue_30d: money(w30Rev), revenue_total: money(lifeRev),
    currency: baseCur, apps,
  };
}
