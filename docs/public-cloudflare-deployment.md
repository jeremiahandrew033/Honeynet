# Honeynet Public Website — Cloudflare Workers Static Assets Deployment

## Overview

The Honeynet public marketing and synthetic interactive demo site is deployed to **Cloudflare Workers Static Assets** as `honeynet-platform`.

- **Source:** `frontend/` built with `npm.cmd run build:public` (`vite build --mode public-site`)
- **Output Directory:** `frontend/dist-public/`
- **Wrangler Config:** `frontend/wrangler.jsonc` (`assets.directory = "./dist-public"`, `not_found_handling = "none"`, `workers_dev = true`)
- **Security Headers:** `frontend/cloudflare-public.headers` copied to `frontend/dist-public/_headers` at deploy time
- **Deployment Script:** `scripts/deploy-public.ps1`

## Architecture & Isolation Guarantees

- **Static Assets Only:** No Worker JavaScript entrypoint (`main`), no API proxies, no KV/D1/R2 bindings, and no operational environment variables are configured.
- **Public-Only Content:** Only `index.html`, `favicon.svg`, `icons.svg`, `images/honeynet-hero.svg`, `assets/*.js|css`, and `_headers` are uploaded.
- **Private Systems Excluded:** Operational dashboard (`workspace.html`), FastAPI backend (`8001`), SQLite databases, Cowrie SSH honeypot (`2222`), Ollama (`11434`), and Tailscale VPN remain completely private and unreachable from the public deployment.
- **404 Enforcement:** `not_found_handling: "none"` ensures unknown or private routes (`/workspace.html`, `/api/health`) return genuine `404` responses rather than falling back to `index.html`.
- **Security Headers (`_headers`):**
  - `Content-Security-Policy` matching production Vite CSP (`default-src 'none'`, `frame-ancestors 'none'`, `connect-src 'self'`, `worker-src 'none'`)
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), fullscreen=(self)`

## Prerequisites

1. Node.js and `npm.cmd` installed.
2. Cloudflare account authenticated locally via browser OAuth:
   ```powershell
   cd d:\honeynet\frontend
   npx.cmd wrangler login
   ```
   Verify authentication:
   ```powershell
   npx.cmd wrangler whoami
   ```

## Deploy

From the repository root (`D:\honeynet`):

```powershell
.\scripts\deploy-public.ps1
```

Dry-run validation (without uploading):

```powershell
.\scripts\deploy-public.ps1 -DryRun
```

## Rollback

To roll back to a previous static asset deployment in Cloudflare:

1. List recent deployments:
   ```powershell
   cd d:\honeynet\frontend
   npx.cmd wrangler deployments list --config wrangler.jsonc
   ```
2. Roll back to a specific version ID:
   ```powershell
   npx.cmd wrangler rollback <VERSION_ID> --config wrangler.jsonc
   ```

To take the public deployment offline completely:

```powershell
cd d:\honeynet\frontend
npx.cmd wrangler delete --config wrangler.jsonc
```
