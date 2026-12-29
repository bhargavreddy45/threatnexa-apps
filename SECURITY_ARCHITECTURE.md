# ThreatNexa Security Architecture & STRIDE Threat Model

## 1. Trust Boundaries

```mermaid
flowchart LR
  Web["threatnexa.in (Public Web)"] --> GAS["Google Apps Script Bridge"]
  GAS --> Admin["ThreatNexa Admin (Tauri v2)"]
  Admin --> Worker["Cloudflare Worker Zero-Trust Proxy"]
  L13["Level 1 / 2 / 3 Clients"] --> Worker
  Worker --> D1["Cloudflare D1 (Incidents & Audit)"]
  Worker --> Resend["Resend HTTPS API (contact@threatnexa.in)"]
  GHA["GitHub Actions DevSecOps Pipeline"] --> Rel["Signed Releases + SBOM + SHA256SUMS"]
```

## 2. STRIDE Analysis & Mitigations

| Category | Threat | Current Control / Mitigation | Roadmap |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Forged API requests or impersonated sender email | Bearer token auth (`timingSafeEqual`) on Worker proxy; verified `threatnexa.in` domain via Resend + Cloudflare Email Routing | Per-user JWT + MFA |
| **Tampering** | Modified desktop installers or local audit logs | `SHA256SUMS.txt` checksums, CycloneDX SBOM (`threatnexa-sbom.cdx.json`), GitHub Artifact Attestations, append-only `audit_log.jsonl` | Authenticode EV/OV code signing |
| **Repudiation** | Unrecorded admin actions or incident edits | Structured timestamped JSONL audit trail (`actor`, `action`, `target`, `status`) + optional D1 server log | Signed centralized SIEM forwarding |
| **Information Disclosure** | Leaked API keys inside source code or binaries | `gitleaks` CI gate, GitHub Actions Secrets, optional Cloudflare Worker proxy keeping `RESEND_API_KEY` strictly server-side | Full migration off compile-time fallback |
| **Denial of Service** | Oversized or malformed payloads to outbound email API | Strict input validation (email format, subject ≤ 200 chars, body ≤ 20,000 chars), request timeouts | Cloudflare Rate Limiting rules |
| **Elevation of Privilege** | Client users accessing admin workflows | Separate role-locked desktop installers (`window.THREATNEXA_LOCKED_APP`), server-side Worker authorization | Full server-enforced RBAC with D1 |

## 3. Incident Response Runbook (Summary)

1. **Detect:** Endpoint posture drop (`< 70`), exposed risky port (`21/22/23/445/3389/5900`), or reported alert.
2. **Triage:** Create or open case in **Incident Cases**, assign severity (`Critical` = 30m SLA, `High` = 2h, `Medium` = 4h, `Low` = 24h), set status to `Investigating`.
3. **Contain:** Apply OS remediation (`apply_laptop_fix`), lock USB storage if needed, or revoke compromised API tokens immediately in Resend / Cloudflare.
4. **Recover & Verify:** Re-run live **Endpoint Posture** scan to confirm Score ≥ 90 (`Grade A`), resolve ticket, and record notes.
5. **Post-Incident:** Export **Executive Security Report (PDF)** and CSV Audit Trail for leadership and compliance review.
