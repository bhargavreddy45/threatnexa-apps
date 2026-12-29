# ThreatNexa Enterprise Zero-Trust API & D1 Backend (Cloudflare)

Deploys a free-tier Cloudflare Worker + optional Cloudflare D1 database so:
- **`RESEND_API_KEY` never lives inside any distributed desktop binary**.
- **Incidents & Audit Logs** sync centrally across devices.

## 1. Deploy the Worker Proxy (2 Minutes)

```powershell
npm install -g wrangler
cd backend\cloudflare-worker
wrangler login
wrangler secret put RESEND_API_KEY
wrangler secret put THREATNEXA_API_TOKEN
wrangler deploy
```

## 2. Optional: Enable Cloudflare D1 Database (Incidents & Centralized Audit)

```powershell
wrangler d1 create threatnexa-db
# Copy the printed database_id into wrangler.toml and uncomment [[d1_databases]]
wrangler d1 execute threatnexa-db --file=schema.sql --remote
wrangler deploy
```

## 3. Connect to GitHub Actions

Add these two repository secrets in **GitHub → Settings → Secrets and variables → Actions**:
- `THREATNEXA_API_URL` = `https://<your-worker-url>/api/send-email`
- `THREATNEXA_CLIENT_TOKEN` = the same value you entered for `THREATNEXA_API_TOKEN`

## API Endpoints

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | Health check (`d1Connected`, `resendConfigured`) |
| `POST` | `/api/send-email` | Bearer | Zero-trust outbound email via Resend (`contact@threatnexa.in`) |
| `GET` / `POST` | `/api/incidents` | Bearer | Multi-tenant incident case management (D1) |
| `GET` / `POST` | `/api/audit` | Bearer | Centralized immutable audit log (D1) |
