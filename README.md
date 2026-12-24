# Cosmic's Terminal

A lightweight, BYOK cross-venue prediction market desk built for smaller bankrolls—spot opposite **Polymarket US vs. Kalshi** hedges, track live 15-minute macro/crypto timers, and enforce a **75/25 bankroll reserve** without storing keys or secrets on a server.

**Live Desk:** https://cosmictroll.github.io/Cosmics-Terminal/  
**Edge Worker:** https://cosmic-terminal.cosmictrollgaming.workers.dev

## What It Does
- **Cross-Venue Hedge Matcher:** Pairs open Kalshi and Polymarket markets by normalized `(category, sorted entities, America/New_York date window, market type & line)`. Shows best `YES` vs. opposite `NO` ask, combined cost, conservative fee-adjusted net edge, and tags each pair **Exact Match** or **Similar (Check Rules)** to flag resolution differences.
- **75/25 Bankroll Reserve Splitter:** Built-in stake calculator caps deployable capital at 75% so 25% stays permanently shielded in reserve.
- **Live Status Banner:** Homebase-inspired top bar showing **Everything is running** or **N thing(s) need attention**, with clickable links straight to the cause (offline/local Worker, failed feeds, live Exact Match hedge opportunities, or active preview mode).
- **1-Click Preview Sample Slate:** Non-destructive read-only demo toggle on Hub and Fleet so visitors can explore sample CPT scores, hedge cards, and 75/25 sizing immediately with no API keys or Worker setup.
- **Zero Server-Side Secrets:** All user trading and AI credentials are bring-your-own-key (BYOK) per request from the browser.

## Architecture
- `index.html` — Single-file frontend hosted on GitHub Pages (with `manifest.json` PWA config).
- `worker.js` — Cloudflare Worker (`cosmic-terminal`) powering `/health`, `/api/hedge/matches`, Sentinel cron sweeps, and KV-backed Fleet tracking (`FLEET_KV`).
- `wrangler.toml` — Worker config, KV binding, non-secret `[vars]`, and 1-minute cron trigger.
- `monitor.py` & `.github/workflows/` — Optional Discord alerting and automated Worker deployment (`deploy-worker.yml` + `monitor.yml`).
- `style.css` — Reference stylesheet mirroring the inline styles inside `index.html`.

## Where It Stands
| Area | Status | Notes |
| --- | --- | --- |
| Live UI, Status Banner & Demo Mode | **Built** | Hosted on GitHub Pages with honest `Local Only` / `Worker Offline` / `Edge Active` status |
| Cross-Venue Hedge Matcher (`GET /api/hedge/matches`) | **Built** | Exact vs. Similar classification with fee buffer & 75/25 stake splitter |
| Cloudflare Worker & Security Audit | **Built** | Fail-closed `SENTINEL_ADMIN_TOKEN` auth, Discord HTTPS webhook validation, KV TTL fixes |
| Continuous Commodities & Basis/APR Feeds | **Simulated / Pending** | Clearly tagged `Simulated` or `Pending feed` until connected to live feeds |
| Sports Signal Density | **In Progress** | Depends on active Polymarket US & Kalshi sports listings |
| External `style.css` Migration | **Optional** | `index.html` currently ships inline styles for single-file portability |

## Secrets & Setup
- **GitHub Actions secrets:** `CLOUDFLARE_API_TOKEN` (required for `deploy-worker.yml`) and `CLOUDFLARE_ACCOUNT_ID`. Optional for `monitor.yml`: `DISCORD_WEBHOOK_URL`, `KALSHI_API_KEY_ID`, `KALSHI_PRIVATE_KEY`, `POLYMARKET_API_KEY`, `POLYMARKET_SECRET`.
- **Cloudflare Worker secret (optional):** Run `wrangler secret put SENTINEL_ADMIN_TOKEN` if you want to trigger `POST /api/sentinel/run-now` manually. The 60-second cron runs regardless.

## Disclaimer
Built for research, risk visualization, and personal tooling on CFTC-regulated US platforms (Kalshi, Polymarket US at `polymarket.us`). Not financial advice.
