/**
 * ThreatNexa Zero-Trust Email & Telemetry Proxy (Cloudflare Worker)
 * Keeps RESEND_API_KEY strictly server-side so zero API keys are embedded
 * in distributed desktop installers (.msi / .exe / .dmg).
 *
 * Required encrypted secrets (set via `wrangler secret put`):
 *   - RESEND_API_KEY        (Resend API key with send access for threatnexa.in)
 *   - THREATNEXA_API_TOKEN  (Shared bearer token for authorized desktop clients)
 *
 * Optional env var:
 *   - FROM_ADDRESS          (defaults to "ThreatNexa Security <contact@threatnexa.in>")
 */

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
};

function respond(status, payload) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: JSON_HEADERS,
  });
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) {
    mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return mismatch === 0;
}

function isValidEmail(email) {
  return typeof email === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim());
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const requestId = crypto.randomUUID();

    if (request.method === "GET" && url.pathname === "/api/health") {
      return respond(200, {
        status: "ok",
        service: "threatnexa-api-proxy",
        timestamp: new Date().toISOString(),
        requestId,
      });
    }

    if (request.method === "POST" && url.pathname === "/api/send-email") {
      const expectedToken = env.THREATNEXA_API_TOKEN || "";
      const authHeader = request.headers.get("Authorization") || "";
      const providedToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";

      if (!expectedToken || !timingSafeEqual(providedToken, expectedToken)) {
        return respond(401, { error: "Unauthorized", requestId });
      }

      if (!env.RESEND_API_KEY) {
        return respond(503, { error: "Email provider not configured", requestId });
      }

      let body;
      try {
        body = await request.json();
      } catch {
        return respond(400, { error: "Invalid JSON payload", requestId });
      }

      const to = typeof body.to === "string" ? body.to.trim() : "";
      const subject = typeof body.subject === "string" ? body.subject.replace(/[\r\n]/g, " ").trim() : "";
      const text = typeof body.text === "string" ? body.text : "";

      if (!isValidEmail(to)) {
        return respond(400, { error: "Invalid recipient email address", requestId });
      }
      if (!subject || subject.length > 200) {
        return respond(400, { error: "Subject is required (max 200 characters)", requestId });
      }
      if (!text || text.length > 20000) {
        return respond(400, { error: "Email body is required (max 20,000 characters)", requestId });
      }

      const fromAddr = env.FROM_ADDRESS || "ThreatNexa Security <contact@threatnexa.in>";
      const resendResp = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.RESEND_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          from: fromAddr,
          to: [to],
          subject,
          text,
        }),
      });

      const resendData = await resendResp.text();
      if (!resendResp.ok) {
        console.log(JSON.stringify({ event: "email_failed", status: resendResp.status, requestId }));
        return respond(resendResp.status, {
          error: "Resend API rejected request",
          details: resendData,
          requestId,
        });
      }

      console.log(JSON.stringify({ event: "email_sent", requestId, timestamp: new Date().toISOString() }));
      return respond(200, { status: "sent", requestId });
    }

    return respond(404, { error: "Not found", requestId });
  },
};
