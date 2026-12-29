/**
 * ThreatNexa Enterprise Zero-Trust API Proxy (Cloudflare Worker + Optional D1)
 *
 * Keeps RESEND_API_KEY strictly server-side so zero API keys are embedded
 * in distributed desktop installers (.msi / .exe / .dmg).
 *
 * Required secrets (`wrangler secret put`):
 *   - RESEND_API_KEY
 *   - THREATNEXA_API_TOKEN
 *
 * Optional D1 binding in wrangler.toml:
 *   - DB (see schema.sql)
 */

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
};

function respond(status, payload) {
  return new Response(JSON.stringify(payload), { status, headers: JSON_HEADERS });
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return mismatch === 0;
}

function isAuthorized(request, env) {
  const expected = env.THREATNEXA_API_TOKEN || "";
  const header = request.headers.get("Authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  return Boolean(expected) && timingSafeEqual(token, expected);
}

function isValidEmail(email) {
  return typeof email === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim());
}

const VALID_SEVERITIES = new Set(["Critical", "High", "Medium", "Low"]);
const VALID_STATUSES = new Set(["New", "Investigating", "Contained", "Resolved"]);

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: JSON_HEADERS });

    const url = new URL(request.url);
    const requestId = crypto.randomUUID();

    if (request.method === "GET" && url.pathname === "/api/health") {
      return respond(200, {
        status: "ok",
        service: "threatnexa-enterprise-api",
        d1Connected: Boolean(env.DB),
        resendConfigured: Boolean(env.RESEND_API_KEY),
        timestamp: new Date().toISOString(),
        requestId,
      });
    }

    if (!isAuthorized(request, env)) {
      return respond(401, { error: "Unauthorized", requestId });
    }

    // 1. Zero-Trust Outbound Email Proxy
    if (request.method === "POST" && url.pathname === "/api/send-email") {
      if (!env.RESEND_API_KEY) return respond(503, { error: "Email provider not configured", requestId });
      let body;
      try { body = await request.json(); } catch { return respond(400, { error: "Invalid JSON payload", requestId }); }

      const to = typeof body.to === "string" ? body.to.trim() : "";
      const subject = typeof body.subject === "string" ? body.subject.replace(/[\r\n]/g, " ").trim() : "";
      const text = typeof body.text === "string" ? body.text : "";

      if (!isValidEmail(to)) return respond(400, { error: "Invalid recipient email address", requestId });
      if (!subject || subject.length > 200) return respond(400, { error: "Subject required (max 200 chars)", requestId });
      if (!text || text.length > 20000) return respond(400, { error: "Body required (max 20000 chars)", requestId });

      const fromAddr = env.FROM_ADDRESS || "ThreatNexa Security <contact@threatnexa.in>";
      const res = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.RESEND_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ from: fromAddr, to: [to], subject, text }),
      });

      const details = await res.text();
      if (!res.ok) return respond(res.status, { error: "Resend API rejected request", details, requestId });

      if (env.DB) {
        await env.DB.prepare(
          "INSERT INTO audit_events (ts_ms, actor, action, target, status, request_id) VALUES (?, ?, ?, ?, ?, ?)"
        ).bind(Date.now(), "API_PROXY", "SEND_EMAIL", to, "SENT", requestId).run();
      }
      return respond(200, { status: "sent", requestId });
    }

    // 2. Centralized Incident Case Management (D1)
    if (url.pathname === "/api/incidents") {
      if (!env.DB) return respond(503, { error: "D1 database binding (DB) not configured", requestId });

      if (request.method === "GET") {
        const { results } = await env.DB.prepare("SELECT * FROM incidents ORDER BY updated_at DESC LIMIT 200").all();
        return respond(200, { incidents: results || [], requestId });
      }

      if (request.method === "POST") {
        let body;
        try { body = await request.json(); } catch { return respond(400, { error: "Invalid JSON", requestId }); }
        const id = typeof body.id === "string" && body.id.trim() ? body.id.trim() : `INC-${Date.now()}`;
        const title = String(body.title || "").trim();
        const severity = VALID_SEVERITIES.has(body.severity) ? body.severity : "Medium";
        const status = VALID_STATUSES.has(body.status) ? body.status : "New";
        const assignee = String(body.assignee || "Unassigned").trim();
        const source = String(body.source || "Endpoint").trim();
        const notes = String(body.notes || "").trim();
        const sla = Number.isFinite(body.sla_minutes) ? Math.max(15, Math.min(10080, Number(body.sla_minutes))) : 240;
        const now = new Date().toISOString();

        if (!title) return respond(400, { error: "Incident title required", requestId });

        await env.DB.prepare(
          `INSERT INTO incidents (id, title, severity, status, assignee, source, notes, sla_minutes, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             title=excluded.title, severity=excluded.severity, status=excluded.status,
             assignee=excluded.assignee, notes=excluded.notes, updated_at=excluded.updated_at`
        ).bind(id, title, severity, status, assignee, source, notes, sla, now, now).run();

        return respond(200, { id, status: "saved", requestId });
      }
    }

    // 3. Centralized Immutable Audit Trail (D1)
    if (url.pathname === "/api/audit") {
      if (!env.DB) return respond(503, { error: "D1 database binding (DB) not configured", requestId });

      if (request.method === "GET") {
        const { results } = await env.DB.prepare("SELECT * FROM audit_events ORDER BY ts_ms DESC LIMIT 200").all();
        return respond(200, { events: results || [], requestId });
      }

      if (request.method === "POST") {
        let body;
        try { body = await request.json(); } catch { return respond(400, { error: "Invalid JSON", requestId }); }
        await env.DB.prepare(
          "INSERT INTO audit_events (ts_ms, actor, action, target, status, request_id) VALUES (?, ?, ?, ?, ?, ?)"
        ).bind(
          Date.now(),
          String(body.actor || "DESKTOP").slice(0, 80),
          String(body.action || "EVENT").slice(0, 120),
          String(body.target || "").slice(0, 200),
          String(body.status || "OK").slice(0, 40),
          requestId
        ).run();
        return respond(201, { status: "logged", requestId });
      }
    }

    return respond(404, { error: "Not found", requestId });
  },
};
