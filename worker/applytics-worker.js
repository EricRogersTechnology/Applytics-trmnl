// Applytics - Cloudflare Worker backend for the TRMNL plugin.
//
// TRMNL polls this Worker (POST) with a user's App Store Connect credentials
// (entered in the plugin's Form Fields). The Worker signs an ES256 JWT, pulls
// the daily Sales reports, and returns the merge variables the Applytics
// templates render. Credentials are never stored or logged; only the computed
// stats are briefly cached at Cloudflare's edge (stale-while-revalidate) so a
// poll answers instantly and can't trip TRMNL's 10s timeout.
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
      return json({ ok: true, service: 'applytics-worker',
        usage: 'POST {key_id, issuer_id, private_key, vendor_number, app_store_url?}' });
    }
    try {
      const cfg = await readConfig(request);
      for (const k of ['key_id', 'issuer_id', 'private_key', 'vendor_number']) {
        if (!cfg[k]) return json({ ...EMPTY, updated_at: 'Setup needed', error: `Missing ${k}` });
      }
      // Stale-while-revalidate: answer TRMNL instantly from the last cached result
      // and refresh in the background. The slow App Store fetches never run in the
      // request path, so a poll physically can't cross TRMNL's 10s timeout (what was
      // flipping the plugin to "degraded"). Served data trails one refresh (~10 min).
      const origin = url.origin;
      const cache = caches.default;
      const appId = (String(cfg.app_store_url || '').match(/id(\d+)/) || [])[1] || 'all';
      const rkey = new Request(`${origin}/__resp/${cfg.vendor_number}/${appId}`);
      let cached = null;
      try { const h = await cache.match(rkey); if (h) cached = await h.json(); } catch (e) {}
      const stale = !cached || (Date.now() - (cached.ts || 0)) > 600000; // refresh at most every 10 min
      if (stale && ctx && ctx.waitUntil) {
        ctx.waitUntil((async () => {
          try {
            const data = await fetchAppStore(cfg, ctx, origin);
            await cache.put(rkey, new Response(JSON.stringify({ data, ts: Date.now() }),
              { headers: { 'content-type': 'application/json', 'cache-control': 'max-age=86400' } }));
          } catch (e) {
            if (!cached) { // surface setup/auth errors instead of an endless "Warming up..."
              try { await cache.put(rkey, new Response(JSON.stringify({ data: { ...EMPTY, updated_at: 'Error', error: String((e && e.message) || e) }, ts: Date.now() }),
                { headers: { 'content-type': 'application/json', 'cache-control': 'max-age=86400' } })); } catch (e2) {}
            }
          }
        })());
      }
      if (cached && cached.data) return json(cached.data);              // instant, from cache
      if (ctx && ctx.waitUntil) return json({ ...EMPTY, updated_at: 'Warming up...' }); // first poll; next has data
      return json(await fetchAppStore(cfg, ctx, origin));               // last resort (no background available)
    } catch (e) {
      return json({ ...EMPTY, updated_at: 'Error', error: String((e && e.message) || e) });
    }
  },
};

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
async function getReport(token, vendor, frequency, date) {
  const qs = new URLSearchParams({
    'filter[frequency]': frequency, 'filter[reportType]': 'SALES', 'filter[reportSubType]': 'SUMMARY',
    'filter[vendorNumber]': vendor, 'filter[reportDate]': date,
  });
  const r = await fetch(`${ASC}?${qs}`, { headers: { Authorization: `Bearer ${token}`, Accept: 'application/a-gzip' } });
  if (r.status === 404) return null;
  if (r.status !== 200) throw new Error(`Apple HTTP ${r.status}`);
  return parseTSV(await new Response(r.body.pipeThrough(new DecompressionStream('gzip'))).text());
}
function parseTSV(text) {
  const lines = text.split('\n').filter((l) => l.trim());
  if (!lines.length) return [];
  const h = lines[0].split('\t');
  return lines.slice(1).map((line) => { const c = line.split('\t'); const row = {}; h.forEach((k, i) => { row[k] = c[i]; }); return row; });
}
const isDownload = (pt) => { pt = (pt || '').toUpperCase(); return !pt.startsWith('IA') && !pt.startsWith('7'); };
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
    const pt = (r['Product Type Identifier'] || '').toUpperCase();
    if (isDownload(pt)) downloads += units;    // fresh installs (not updates / IAP)
    if (pt.startsWith('7')) updates += units;  // app updates
    cur[c] = (cur[c] || 0) + proceeds;         // proceeds kept per currency
    const appId = parentSku ? (skuToId[parentSku] || appFilter || id) : id; // IAP -> parent app
    if (appId) {
      apps[appId] = apps[appId] || { name: '', downloads: 0, revenue: 0 };
      if (!parentSku && (r['Title'] || '').trim()) apps[appId].name = (r['Title'] || '').trim();
      if (isDownload(pt)) apps[appId].downloads += units;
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

async function computeLifetime(token, vendor, appFilter, appSku, byDate, latest, primaryMeta) {
  const endD = new Date(latest + 'T00:00:00Z');
  const ey = endD.getUTCFullYear(), em = endD.getUTCMonth() + 1;
  const relY = (primaryMeta && primaryMeta.releaseDate) ? new Date(primaryMeta.releaseDate).getUTCFullYear() : 0;
  const startY = relY ? Math.max(relY, ey - 6) : ey - 3;
  const periods = [];
  for (let y = startY; y < ey; y++) periods.push(['YEARLY', String(y)]);
  for (let mo = 1; mo < em; mo++) periods.push(['MONTHLY', `${ey}-${String(mo).padStart(2, '0')}`]);
  const hist = await Promise.all(periods.slice(-12).map(async ([f, d]) => {
    try { return await getReport(token, vendor, f, d); } catch (e) { return null; }
  }));
  let dl = 0, up = 0; const cur = {};
  const add = (a) => { dl += a.downloads; up += a.updates; for (const k in a.cur) cur[k] = (cur[k] || 0) + a.cur[k]; };
  for (const rows of hist) if (rows) add(aggregate(rows, appFilter, appSku));
  const cmPrefix = `${ey}-${String(em).padStart(2, '0')}`;
  for (const dd in byDate) if (dd.startsWith(cmPrefix)) add(byDate[dd]);
  return { dl, up, cur };
}

async function fetchAppStore(cfg, ctx, cacheBase) {
  const token = await signToken(cfg.key_id, cfg.issuer_id, cfg.private_key);
  let appFilter = null;
  if (cfg.app_store_url) { const m = String(cfg.app_store_url).match(/id(\d+)/); if (m) appFilter = m[1]; }
  const primaryMeta = appFilter ? await lookupITunes(appFilter) : null;
  const day = 86400000, today = Date.now();
  const dates = []; for (let o = 1; o <= 32; o++) dates.push(ymd(today - o * day));
  // Finalized daily reports never change, so cache each past day and only hit
  // Apple for the newest few (still settling) plus any cache misses. This keeps
  // a warm poll to a handful of fetches instead of 32 -- fetching all 32 every
  // time blew past TRMNL's 10s timeout and flipped the plugin to "degraded".
  const cache = caches.default;
  const cbase = cacheBase || 'https://applytics.cache';
  const dayKey = (d) => new Request(`${cbase}/__day/${cfg.vendor_number}/${d}`);
  const FRESH = 3; // always re-fetch the newest 3 days (Apple can still restate them)
  const toStore = [];
  const results = await Promise.all(dates.map(async (d, idx) => {
    if (idx >= FRESH) {
      try { const hit = await cache.match(dayKey(d)); if (hit) return { date: d, rows: await hit.json() }; } catch (e) {}
    }
    try {
      const rows = await getReport(token, cfg.vendor_number, 'DAILY', d);
      if (idx >= FRESH) toStore.push([d, rows]); // finalized -> cache it (incl. quiet 404 days)
      return { date: d, rows };
    } catch (e) { return { date: d, err: String(e.message || e) }; }
  }));
  // Persist finalized days (we're off the hot path -- fetchAppStore runs inside the
  // background refresh), so later refreshes only fetch the newest few days.
  await Promise.all(toStore.map(([d, rows]) =>
    cache.put(dayKey(d), new Response(JSON.stringify(rows == null ? null : rows),
      { headers: { 'content-type': 'application/json', 'cache-control': 'max-age=3456000' } })).catch(() => {})));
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
  // --- all-time: cached for 6h and recomputed here when cold. This whole
  // function runs in the background refresh, so the slow history fetches never
  // block TRMNL's poll (10s timeout). ---
  let lifeDl = w30.dl, lifeUp = w30.up, lifeCur = { ...w30.cur }; // floor if history is unavailable
  const ckey = new Request(`${cbase}/__lt/${cfg.vendor_number}/${appFilter || 'all'}`);
  let ltFresh = false;
  try { const hit = await cache.match(ckey); if (hit) { const c = await hit.json(); lifeDl = c.dl || 0; lifeUp = c.up || 0; lifeCur = c.cur || {}; ltFresh = true; } } catch (e) {}
  if (!ltFresh) { // 6h all-time cache is cold -- recompute now (safe, we're off the hot path)
    try {
      const fresh = await computeLifetime(token, cfg.vendor_number, appFilter, appSku, byDate, latest, primaryMeta);
      lifeDl = fresh.dl; lifeUp = fresh.up; lifeCur = fresh.cur;
      await cache.put(ckey, new Response(JSON.stringify(fresh), { headers: { 'content-type': 'application/json', 'cache-control': 'max-age=21600' } }));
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
  return {
    has_data: true, updated_at: latest,
    app_name: primary.name, app_icon: cfg.app_icon_url || primary.icon,
    app_rating: primary.rating, app_ratings_count: primary.ratings_count,
    downloads_day: t.dl, downloads_7d: w7.dl, downloads_30d: w30.dl, downloads_total: lifeDl,
    updates_day: t.up, updates_7d: w7.up, updates_30d: w30.up, updates_total: lifeUp,
    revenue_day: money(tRev), revenue_7d: money(w7Rev), revenue_30d: money(w30Rev), revenue_total: money(lifeRev),
    currency: baseCur, apps,
  };
}
