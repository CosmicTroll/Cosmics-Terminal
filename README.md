
README.md

100%


# Cosmic's Terminal
A lightweight, bring-your-own-key (BYOK) prediction market and perpetuals desk built for CFTC-regulated US platforms (`polymarket.us` and Kalshi), with a stateless Cloudflare Worker edge proxy.
- **Live Desk:** https://cosmictroll.github.io/Cosmics-Terminal/
- **Edge Worker:** https://cosmic-terminal.cosmictrollgaming.workers.dev
## What It Does
- **Cross-Venue Hedge Matcher (`GET /api/hedge/matches`):** Normalizes open Kalshi and Polymarket markets by `(category, sorted entities, America/New_York date window, market type & numeric line)` so unrelated games or spreads never pair. Surfaces **`Exact Match`** vs. **`Similar · Check Rules`** cards showing both legs side by side, combined cost (`¢`), gross spread, conservative fee-adjusted net edge, and resolution-risk notes.
- **75/25 Bankroll Reserve Splitter:** Built-in inline stake splitter caps deployable capital at **75%** and locks **25%** in permanent reserve on every hedge card and execution check.
- **Homebase-Inspired Live Status Banner:** Shows a calm green **`Everything is running`** bar with a live `Last checked` timestamp when healthy, or an amber/red **`N thing(s) need attention`** list with clickable links straight to Vault, feed retries, or live `Exact Match` hedge opportunities.
- **Quant Copilot:** Relays questions through `POST /api/agent/gemini` strictly for **spread & fee analysis only — never predicts outcomes**.
- **1-Click Preview Sample Slate:** Non-destructive read-only walkthrough on Hub and Fleet showing realistic sample CPT scores, 3 sample hedge pairs, and 75/25 reserve sizing—no API keys or Worker setup required.
- **Zero Server-Side Secrets (BYOK):** User credentials (`KALSHI-ACCESS-KEY-ID`, `X-KALSHI-PEM`, `X-POLY-KEY`, `X-POLY-SECRET`, `X-POLY-PASSPHRASE`, `X-GEMINI-KEY`) travel per request in headers and are never written to `FLEET_KV` or logged.
## Architecture
| File | Role |
| :--- | :--- |
| `index.html` | Single-file PWA frontend (inline CSS/JS, Hub, Hedge Matcher, Poly, Kalshi, Fleet, Vault, Status Banner) |
| `worker.js` | Stateless Cloudflare Worker proxy, RSA-PSS signer, Hedge Matcher, Zero-Path Prover cron, SSRF-guarded Discord alerts |
| `wrangler.toml` | Cloudflare Worker manifest (`FLEET_KV` binding, 1-minute cron trigger, public `[vars]`) |
| `manifest.json` | PWA install, share-target, and shortcut configuration scoped to `/Cosmics-Terminal/` |
| `monitor.py` | Optional Python portfolio/alert script invoked by GitHub Actions |
| `.github/workflows/deploy-worker.yml` | Runs `node --check worker.js` and deploys to Cloudflare Workers on push |
| `.github/workflows/monitor.yml` | Scheduled market monitor workflow |
| `style.css` | Standalone stylesheet mirror (utility reference; `index.html` currently uses inline `<style>`) |
## Where It Stands
| Area | Status | Notes |
| :--- | :--- | :--- |
| Edge proxy, RSA-PSS signing, `/health`, `/api/hedge/matches` | **Built** | Fail-closed auth on `/api/sentinel/run-now`, HTTPS Discord webhook validation, KV TTLs & `Cache-Control` headers |
| Hub, Hedge Cards, 75/25 Splitter, Status Banner, Sample Slate | **Built** | Live `#edgePill` probe (`Local Only` / `Worker Offline` / `Edge Active`) and single-button preview exit |
| 5 Continuous Commodities & perp basis / margin APR | **Simulated / Pending** | Clearly badged `Simulated` and `Pending feed` until a live commodities/funding feed is wired |
| `app.js`, `markets.json`, `style.css` | **Legacy / Reference** | Retained in repo for reference; `index.html` only loads `manifest.json` |
| `SENTINEL_ADMIN_TOKEN` manual cron trigger | **Optional** | Fails closed (`503`) unless explicitly configured via `wrangler secret put` |
## Secrets & Setup
### GitHub Actions Secrets
- `CLOUDFLARE_API_TOKEN` — required for `deploy-worker.yml`
- `DISCORD_WEBHOOK_URL`, `KALSHI_API_KEY_ID`, `KALSHI_PRIVATE_KEY`, `POLYMARKET_API_KEY`, `POLYMARKET_SECRET` — optional, used by `monitor.yml` / `monitor.py`
### Cloudflare Worker Secrets (Optional)
- `SENTINEL_ADMIN_TOKEN` — enables manual `POST /api/sentinel/run-now` triggers (automatic 60s cron works without it)
### Local Syntax Check
```bash
node --check worker.js
python3 -m py_compile monitor.py
```
## Compliance & Disclaimer
Cosmic's Terminal targets **CFTC-regulated US prediction markets** (`polymarket.us` and Kalshi) and read-only sportsbook slip monitoring. It is informational software only—**not financial, legal, or investment advice**. Always verify market wording, settlement sources, and fees before trading.
Displaying README.md.
