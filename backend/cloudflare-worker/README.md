# ThreatNexa Zero-Trust API Proxy (Cloudflare Worker)

Deploys a free-tier Cloudflare Worker so **`RESEND_API_KEY` never lives inside any distributed desktop binary** (`.msi` / `.exe` / `.dmg`).

## Deploy (2 Minutes)

```powershell
npm install -g wrangler
cd backend\cloudflare-worker
wrangler login
wrangler secret put RESEND_API_KEY
wrangler secret put THREATNEXA_API_TOKEN
wrangler deploy
```

Copy the deployed Worker URL (for example `https://threatnexa-api-proxy.<your-subdomain>.workers.dev`).

## Connect to GitHub Actions

Add these two repository secrets in **GitHub → Settings → Secrets and variables → Actions**:

- `THREATNEXA_API_URL` = `https://<your-worker-url>/api/send-email`
- `THREATNEXA_CLIENT_TOKEN` = the same value you entered for `THREATNEXA_API_TOKEN`

Once set, ThreatNexa's Rust backend automatically routes outbound mail through the Worker proxy instead of embedding `RESEND_API_KEY`.
