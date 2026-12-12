# Applytics Worker (Cloudflare)

The free serverless backend that makes Applytics a **public** TRMNL plugin: each
user enters their own App Store Connect credentials in the plugin's form, TRMNL
polls this Worker with them, and the Worker signs the JWT, pulls the Sales
reports, and returns the numbers. **Credentials are never stored or logged;**
computed stats are cached in **Workers KV** so polls stay fast and never trip
TRMNL's 10-second timeout.

## Deploy (no tools needed)
1. Sign in at https://dash.cloudflare.com (free).
2. **Workers & Pages → Create → Create Worker** → name `applytics` → **Deploy**.
3. **Edit code** → delete the starter → paste all of `applytics-worker.js` → **Deploy**.
4. **Add Workers KV** (needed for fast, reliable polls):
   - **Storage & Databases → KV → Create a namespace** → name it `applytics`.
   - Back on the Worker → **Settings → Bindings → Add → KV namespace** → **Variable name** `APPLYTICS_KV` → choose the `applytics` namespace → **Deploy**.
   - **Why it matters:** Cloudflare's edge Cache API (`caches.default`) is a silent **no-op on `*.workers.dev`**, so KV is what actually persists results between polls. It is required: without it the Worker only answers "Setup needed". On a new setup, expect "Warming up..." for the first few polls while it loads your history. Verify the binding with `curl https://applytics.<your-subdomain>.workers.dev/` → it should report `"kv":true`.
5. Copy your URL: `https://applytics.<your-subdomain>.workers.dev`.

CLI alternative: `npx wrangler deploy` from this folder (add the KV namespace binding to `wrangler.toml` as `APPLYTICS_KV`).

## Wire it to TRMNL (Polling + Form Fields)
- **Strategy:** Polling   **Verb:** POST   **URL:** your Worker URL
- **Headers:** `Content-Type: application/json`
- **Body:**
  `{"key_id":"{{ asc_key_id }}","issuer_id":"{{ asc_issuer_id }}","private_key":"{{ asc_private_key }}","vendor_number":"{{ asc_vendor_number }}","app_store_url":"{{ app_store_url }}","app_icon_url":"{{ app_icon_url }}"}`
- **Form Fields:** `asc_key_id`, `asc_issuer_id`, `asc_private_key` (text), `asc_vendor_number` (several numbers, comma-separated, are added together — e.g. after moving from an individual to a company account), `app_store_url` (url, optional — **blank shows all your apps**; set one link to pin to a single app), `app_icon_url` (url, optional)
- Paste the four `src/*.liquid` files as the markup.

## Security
- Credentials pass through in memory per request, never stored or logged. KV holds your sales reports and the totals made from them, filed under a hash of your Issuer ID — never keys or tokens — and they are only returned after Apple has accepted your key on that same poll.
- Use a **Sales-only** key (least privilege).
- Don't want a shared Worker? Deploy **your own** (above) and point the plugin at your URL — your key only touches infrastructure you control.
