/**
 * ThreatNexa Enterprise Zero-Trust API Proxy (Cloudflare Worker + D1)
 *
 * Keeps RESEND_API_KEY strictly server-side so zero API keys are embedded
 * in distributed desktop installers (.msi / .exe / .dmg).
 *
 * Required secrets (`wrangler secret put`):
 *   - RESEND_API_KEY
 *   - THREATNEXA_API_TOKEN
 *
 * D1 binding in wrangler.toml:
 *   - DB (see schema.sql)
 */

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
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
const TG_COOLDOWN_MS = 15 * 60 * 1000;
const tgDedupeMap = new Map();
function tgEsc(v) { return String(v || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"); }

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
        telegramConfigured: Boolean(env.TELEGRAM_BOT_TOKEN),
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

    if (!env.DB) {
      return respond(503, { error: "D1 database binding (DB) not configured", requestId });
    }

    // 2. Centralized Incident Case Management
    if (url.pathname === "/api/incidents") {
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

    // 3. Centralized Immutable Audit Trail
    if (url.pathname === "/api/audit") {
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

    // 4. Multi-Laptop Fleet Rollup (Clients only — exclude Admin laptop)
    if (url.pathname === "/api/endpoints") {
      const isExcludedAdminHost = (h, u) => {
        const hn = String(h || "").trim().toUpperCase();
        const un = String(u || "").trim().toLowerCase();
        return un === "admin" || un === "reddy" || hn === "DESKTOP-T0DMLK9" || hn === "MAIN-PC-01";
      };
      if (request.method === "GET") {
        const { results } = await env.DB.prepare("SELECT * FROM endpoints ORDER BY score ASC, last_seen DESC LIMIT 200").all();
        const clientOnly = (results || []).filter(r => !isExcludedAdminHost(r.hostname, r.username));
        return respond(200, { endpoints: clientOnly, requestId });
      }
      if (request.method === "POST") {
        let body;
        try { body = await request.json(); } catch { return respond(400, { error: "Invalid JSON", requestId }); }
        const hostname = String(body.hostname || "").trim().slice(0, 120);
        const username = String(body.username || "unknown").trim().slice(0, 80);
        if (!hostname) return respond(400, { error: "hostname required", requestId });
        if (body.is_admin === true || isExcludedAdminHost(hostname, username)) {
          return respond(200, { hostname, status: "skipped_admin_device", requestId });
        }
        const now = new Date().toISOString();
        await env.DB.prepare(
          `INSERT INTO endpoints (hostname, username, os, score, grade, defender_active, firewall_profiles, bitlocker, usb_locked, last_seen)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(hostname) DO UPDATE SET
             username=excluded.username, os=excluded.os, score=excluded.score, grade=excluded.grade,
             defender_active=excluded.defender_active, firewall_profiles=excluded.firewall_profiles,
             bitlocker=excluded.bitlocker, usb_locked=excluded.usb_locked, last_seen=excluded.last_seen`
        ).bind(
          hostname,
          String(body.username || "unknown").slice(0, 80),
          String(body.os || "Windows").slice(0, 80),
          Math.max(0, Math.min(100, Number(body.score || 0))),
          String(body.grade || "C").slice(0, 4),
          body.defender_active ? 1 : 0,
          Number(body.firewall_profiles || 0),
          body.bitlocker ? 1 : 0,
          body.usb_locked ? 1 : 0,
          now
        ).run();
        return respond(200, { hostname, status: "synced", requestId });
      }
    }

    // 5. Cross-Laptop Meetings Sync
    if (url.pathname === "/api/meetings") {
      if (request.method === "GET") {
        const { results } = await env.DB.prepare("SELECT * FROM meetings ORDER BY created_at DESC LIMIT 100").all();
        return respond(200, { meetings: results || [], requestId });
      }
      if (request.method === "POST") {
        let body;
        try { body = await request.json(); } catch { return respond(400, { error: "Invalid JSON", requestId }); }
        const id = String(body.id || `MTG-${Date.now()}`).slice(0, 80);
        const title = String(body.title || "").trim().slice(0, 160);
        const roomSlug = String(body.room_slug || "").trim().slice(0, 120);
        if (!title || !roomSlug) return respond(400, { error: "title and room_slug required", requestId });
        const now = new Date().toISOString();
        await env.DB.prepare(
          `INSERT INTO meetings (id, title, company, room_slug, allowed_roles, scheduled_at, created_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             title=excluded.title, company=excluded.company, allowed_roles=excluded.allowed_roles, scheduled_at=excluded.scheduled_at`
        ).bind(
          id, title, String(body.company || "General").slice(0, 100), roomSlug,
          String(body.allowed_roles || "admin,level1,level2,level3").slice(0, 100),
          String(body.scheduled_at || "").slice(0, 60),
          String(body.created_by || "ADMIN").slice(0, 40),
          now
        ).run();
        return respond(200, { id, status: "saved", requestId });
      }
    }

    // 6. Tracked Domains & SSL Expiry Sync
    if (url.pathname === "/api/domains") {
      if (request.method === "GET") {
        const { results } = await env.DB.prepare("SELECT * FROM domains ORDER BY updated_at DESC LIMIT 200").all();
        return respond(200, { domains: results || [], requestId });
      }
      if (request.method === "POST") {
        let body;
        try { body = await request.json(); } catch { return respond(400, { error: "Invalid JSON", requestId }); }
        const domain = String(body.domain || "").trim().toLowerCase().slice(0, 160);
        if (!domain || !domain.includes(".")) return respond(400, { error: "valid domain required", requestId });
        const now = new Date().toISOString();
        await env.DB.prepare(
          `INSERT INTO domains (domain, ssl_expiry, renewal_date, dns_score, last_check, updated_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(domain) DO UPDATE SET
             ssl_expiry=excluded.ssl_expiry, renewal_date=excluded.renewal_date,
             dns_score=excluded.dns_score, last_check=excluded.last_check, updated_at=excluded.updated_at`
        ).bind(
          domain,
          String(body.ssl_expiry || "").slice(0, 20),
          String(body.renewal_date || "").slice(0, 20),
          body.dns_score == null ? null : Number(body.dns_score),
          String(body.last_check || "").slice(0, 40),
          now
        ).run();
        return respond(200, { domain, status: "saved", requestId });
      }
    }

    // 7. Employee Awareness Quiz Results
    if (url.pathname === "/api/quiz") {
      if (request.method === "GET") {
        const { results } = await env.DB.prepare("SELECT * FROM quiz_results ORDER BY completed_at DESC LIMIT 200").all();
        return respond(200, { results: results || [], requestId });
      }
      if (request.method === "POST") {
        let body;
        try { body = await request.json(); } catch { return respond(400, { error: "Invalid JSON", requestId }); }
        const id = String(body.id || `QZ-${Date.now()}`).slice(0, 80);
        const now = new Date().toISOString();
        await env.DB.prepare(
          `INSERT INTO quiz_results (id, user_name, role, score, total, passed, completed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        ).bind(
          id,
          String(body.user_name || "Employee").slice(0, 80),
          String(body.role || "level3").slice(0, 20),
          Number(body.score || 0),
          Math.max(1, Number(body.total || 5)),
          body.passed ? 1 : 0,
          now
        ).run();
        return respond(201, { id, status: "recorded", requestId });
      }
    }

    // 8. Client Billing / Plan & Renewal Records
    if (url.pathname === "/api/billing") {
      if (request.method === "GET") {
        const { results } = await env.DB.prepare("SELECT * FROM client_billing ORDER BY updated_at DESC LIMIT 200").all();
        return respond(200, { records: results || [], requestId });
      }
      if (request.method === "POST") {
        let body;
        try { body = await request.json(); } catch { return respond(400, { error: "Invalid JSON", requestId }); }
        const id = String(body.id || `BIL-${Date.now()}`).slice(0, 80);
        const company = String(body.company || "").trim().slice(0, 120);
        if (!company) return respond(400, { error: "company required", requestId });
        const now = new Date().toISOString();
        await env.DB.prepare(
          `INSERT INTO client_billing (id, company, plan_tier, monthly_inr, seats, renewal_date, status, notes, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             company=excluded.company, plan_tier=excluded.plan_tier, monthly_inr=excluded.monthly_inr,
             seats=excluded.seats, renewal_date=excluded.renewal_date, status=excluded.status,
             notes=excluded.notes, updated_at=excluded.updated_at`
        ).bind(
          id, company,
          String(body.plan_tier || "Founding Pilot").slice(0, 60),
          Math.max(0, Number(body.monthly_inr || 0)),
          Math.max(1, Number(body.seats || 1)),
          String(body.renewal_date || "").slice(0, 20),
          String(body.status || "Pilot").slice(0, 30),
          String(body.notes || "").slice(0, 300),
          now
        ).run();
        return respond(200, { id, status: "saved", requestId });
      }
    }


    // 9. Cross-Laptop Client Directory Sync (state.clients)
    if (url.pathname === "/api/state") {
      if (request.method === "GET") {
        const cRow = await env.DB.prepare("SELECT payload, updated_at FROM app_state WHERE id = 'clients'").first();
        const sRow = await env.DB.prepare("SELECT payload, updated_at FROM app_state WHERE id = 'staff'").first();
        const chRow = await env.DB.prepare("SELECT payload, updated_at FROM app_state WHERE id = 'caseChats'").first();
        const pcRow = await env.DB.prepare("SELECT payload, updated_at FROM app_state WHERE id = 'privateChats'").first();
        const apRow = await env.DB.prepare("SELECT payload, updated_at FROM app_state WHERE id = 'approvals'").first();
        const lvRow = await env.DB.prepare("SELECT payload, updated_at FROM app_state WHERE id = 'leaves'").first();
        return respond(200, {
          clients: cRow ? JSON.parse(cRow.payload || "[]") : [],
          staff: sRow ? JSON.parse(sRow.payload || "[]") : [],
          caseChats: chRow ? JSON.parse(chRow.payload || "{}") : {},
          privateChats: pcRow ? JSON.parse(pcRow.payload || "{}") : {},
          approvals: apRow ? JSON.parse(apRow.payload || "[]") : [],
          leaves: lvRow ? JSON.parse(lvRow.payload || "[]") : [],
          updated_at: [cRow?.updated_at, sRow?.updated_at, chRow?.updated_at, pcRow?.updated_at, apRow?.updated_at, lvRow?.updated_at].filter(Boolean).sort().pop() || null,
          requestId,
        });
      }
      if (request.method === "POST") {
        let body;
        try { body = await request.json(); } catch { return respond(400, { error: "Invalid JSON", requestId }); }
        const hasClients = Array.isArray(body.clients);
        const hasStaff = Array.isArray(body.staff);
        const hasChats = body.caseChats && typeof body.caseChats === "object" && !Array.isArray(body.caseChats);
        const hasPrivateChats = body.privateChats && typeof body.privateChats === "object" && !Array.isArray(body.privateChats);
        const hasApprovals = Array.isArray(body.approvals);
        const hasLeaves = Array.isArray(body.leaves);
        if (!hasClients && !hasStaff && !hasChats && !hasPrivateChats && !hasApprovals && !hasLeaves) return respond(400, { error: "state payload required", requestId });
        const now = new Date().toISOString();
        let count = 0;
        if (hasClients) {
          const serialized = JSON.stringify(body.clients);
          if (serialized.length > 900000) return respond(413, { error: "Clients payload too large", requestId });
          await env.DB.prepare(
            `INSERT INTO app_state (id, payload, updated_at) VALUES ('clients', ?, ?)
             ON CONFLICT(id) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at`
          ).bind(serialized, now).run();
          count += body.clients.length;
        }
        if (hasStaff) {
          const serialized = JSON.stringify(body.staff);
          if (serialized.length > 900000) return respond(413, { error: "Staff payload too large", requestId });
          await env.DB.prepare(
            `INSERT INTO app_state (id, payload, updated_at) VALUES ('staff', ?, ?)
             ON CONFLICT(id) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at`
          ).bind(serialized, now).run();
          count += body.staff.length;
        }
        const mergeListById = (existingArr, incomingArr, sortByTs) => {
          const map = new Map();
          for (const item of (Array.isArray(existingArr) ? existingArr : [])) {
            if (item && item.id) map.set(String(item.id), item);
          }
          for (const item of (Array.isArray(incomingArr) ? incomingArr : [])) {
            if (item && item.id) {
              const id = String(item.id);
              const prev = map.get(id);
              map.set(id, prev ? { ...prev, ...item } : item);
            }
          }
          const out = Array.from(map.values());
          if (sortByTs) out.sort((a, b) => (Number(a.ts) || 0) - (Number(b.ts) || 0));
          return out;
        };
        const mergeChatMaps = (existingMap, incomingMap) => {
          const out = { ...(existingMap && typeof existingMap === "object" && !Array.isArray(existingMap) ? existingMap : {}) };
          for (const [k, list] of Object.entries(incomingMap || {})) {
            if (!Array.isArray(list)) continue;
            out[k] = mergeListById(out[k], list, true);
          }
          return out;
        };
        if (hasChats) {
          const prevRow = await env.DB.prepare("SELECT payload FROM app_state WHERE id = 'caseChats'").first();
          const merged = mergeChatMaps(prevRow ? JSON.parse(prevRow.payload || "{}") : {}, body.caseChats);
          const serialized = JSON.stringify(merged);
          if (serialized.length > 900000) return respond(413, { error: "caseChats payload too large", requestId });
          await env.DB.prepare(
            `INSERT INTO app_state (id, payload, updated_at) VALUES ('caseChats', ?, ?)
             ON CONFLICT(id) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at`
          ).bind(serialized, now).run();
        }
        if (hasPrivateChats) {
          const prevRow = await env.DB.prepare("SELECT payload FROM app_state WHERE id = 'privateChats'").first();
          const merged = mergeChatMaps(prevRow ? JSON.parse(prevRow.payload || "{}") : {}, body.privateChats);
          const serialized = JSON.stringify(merged);
          if (serialized.length > 900000) return respond(413, { error: "privateChats payload too large", requestId });
          await env.DB.prepare(
            `INSERT INTO app_state (id, payload, updated_at) VALUES ('privateChats', ?, ?)
             ON CONFLICT(id) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at`
          ).bind(serialized, now).run();
        }
        if (hasApprovals) {
          const prevRow = await env.DB.prepare("SELECT payload FROM app_state WHERE id = 'approvals'").first();
          const merged = mergeListById(prevRow ? JSON.parse(prevRow.payload || "[]") : [], body.approvals, false);
          const serialized = JSON.stringify(merged);
          if (serialized.length > 500000) return respond(413, { error: "approvals payload too large", requestId });
          await env.DB.prepare(
            `INSERT INTO app_state (id, payload, updated_at) VALUES ('approvals', ?, ?)
             ON CONFLICT(id) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at`
          ).bind(serialized, now).run();
        }
        if (hasLeaves) {
          const prevRow = await env.DB.prepare("SELECT payload FROM app_state WHERE id = 'leaves'").first();
          const merged = mergeListById(prevRow ? JSON.parse(prevRow.payload || "[]") : [], body.leaves, false);
          const serialized = JSON.stringify(merged);
          if (serialized.length > 500000) return respond(413, { error: "leaves payload too large", requestId });
          await env.DB.prepare(
            `INSERT INTO app_state (id, payload, updated_at) VALUES ('leaves', ?, ?)
             ON CONFLICT(id) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at`
          ).bind(serialized, now).run();
        }
        return respond(200, { status: "synced", count, clientsCount: hasClients ? body.clients.length : null, staffCount: hasStaff ? body.staff.length : null, updated_at: now, requestId });
      }
    }

    // 10. Zero-Trust Free Mobile Alerts via Telegram Bot API
    if (url.pathname === "/api/telegram/status" && request.method === "GET") {
      return respond(200, {
        configured: Boolean(env.TELEGRAM_BOT_TOKEN),
        adminChatConfigured: Boolean(env.TELEGRAM_ADMIN_CHAT_ID),
        requestId,
      });
    }

    if (url.pathname === "/api/telegram/updates" && request.method === "GET") {
      if (!env.TELEGRAM_BOT_TOKEN) return respond(503, { error: "TELEGRAM_BOT_TOKEN secret is not configured on Worker", requestId });
      const res = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/getUpdates?limit=25`);
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) return respond(502, { error: data.description || "Telegram getUpdates failed", requestId });
      const seen = new Map();
      for (const u of (Array.isArray(data.result) ? data.result : []).slice().reverse()) {
        const msg = u.message || u.edited_message;
        const chat = msg && msg.chat;
        if (!chat || chat.id == null) continue;
        const id = String(chat.id);
        if (seen.has(id)) continue;
        seen.set(id, {
          chatId: id,
          firstName: String(chat.first_name || chat.title || "User").slice(0, 80),
          username: String(chat.username || "").slice(0, 60),
          lastText: String((msg && msg.text) || "").slice(0, 80),
          date: msg && msg.date ? new Date(msg.date * 1000).toISOString() : null,
        });
      }
      return respond(200, { chats: Array.from(seen.values()), requestId });
    }

    if (url.pathname === "/api/telegram/send" && request.method === "POST") {
      if (!env.TELEGRAM_BOT_TOKEN) return respond(503, { error: "TELEGRAM_BOT_TOKEN secret is not configured on Worker", requestId });
      let body;
      try { body = await request.json(); } catch { return respond(400, { error: "Invalid JSON", requestId }); }
      const level = String(body.level || "").toLowerCase();
      let chatId = String(body.chatId || "").trim();
      if (!chatId && level === "admin" && env.TELEGRAM_ADMIN_CHAT_ID) {
        chatId = String(env.TELEGRAM_ADMIN_CHAT_ID).trim();
      }
      if (!/^-?\d{5,20}$/.test(chatId)) {
        return respond(400, { error: "Valid numeric Telegram chatId required", requestId });
      }
      const dedupeKey = String(body.dedupeKey || "").trim();
      if (dedupeKey && !body.bypassCooldown) {
        const key = `${chatId}:${dedupeKey}`;
        const prevTs = tgDedupeMap.get(key) || 0;
        if (Date.now() - prevTs < TG_COOLDOWN_MS) {
          return respond(200, { status: "skipped_cooldown", chatId, requestId });
        }
        tgDedupeMap.set(key, Date.now());
        if (tgDedupeMap.size > 500) {
          const cutoff = Date.now() - TG_COOLDOWN_MS;
          for (const [k, ts] of tgDedupeMap.entries()) { if (ts < cutoff) tgDedupeMap.delete(k); }
        }
      }
      const sev = String(body.severity || "Info").slice(0, 24);
      const sevIcon = /crit/i.test(sev) ? "🚨" : (/high|urg/i.test(sev) ? "⚠️" : "🔔");
      const title = String(body.title || "ThreatNexa Alert").slice(0, 140);
      const msgText = String(body.message || "").slice(0, 1200);
      const clientName = String(body.clientName || "").slice(0, 80);
      const roleLabel = level ? level.toUpperCase() : "ALERT";
      const lines = [
        `${sevIcon} <b>${tgEsc(title)}</b>`,
        `<b>Level:</b> ${tgEsc(roleLabel)} · <b>Severity:</b> ${tgEsc(sev)}`,
      ];
      if (clientName) lines.push(`<b>Client:</b> ${tgEsc(clientName)}`);
      if (msgText) lines.push("", tgEsc(msgText));
      lines.push("", `<i>ThreatNexa Security Alert · ${new Date().toISOString().slice(0, 16).replace("T", " ")} UTC</i>`);

      const tgRes = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chat_id: chatId,
          text: lines.join("\n"),
          parse_mode: "HTML",
          disable_web_page_preview: true,
        }),
      });
      const tgData = await tgRes.json().catch(() => ({}));
      if (!tgRes.ok || !tgData.ok) {
        return respond(502, { error: tgData.description || "Telegram sendMessage failed", requestId });
      }
      return respond(200, { status: "sent", chatId, messageId: tgData.result && tgData.result.message_id, requestId });
    }

    return respond(404, { error: "Not found", requestId });
  },
};
