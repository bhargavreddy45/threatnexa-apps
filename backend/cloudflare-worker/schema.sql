-- ThreatNexa Enterprise Multi-Tenant Database Schema (Cloudflare D1 / SQLite)

CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
  status TEXT NOT NULL CHECK (status IN ('New', 'Investigating', 'Contained', 'Resolved')),
  assignee TEXT NOT NULL DEFAULT 'Unassigned',
  source TEXT NOT NULL DEFAULT 'Endpoint',
  notes TEXT NOT NULL DEFAULT '',
  sla_minutes INTEGER NOT NULL DEFAULT 240,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);

CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_ms INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  status TEXT NOT NULL,
  request_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts_ms DESC);

CREATE TABLE IF NOT EXISTS endpoints (
  hostname TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  os TEXT NOT NULL,
  score INTEGER NOT NULL,
  grade TEXT NOT NULL,
  defender_active INTEGER NOT NULL DEFAULT 0,
  firewall_profiles INTEGER NOT NULL DEFAULT 0,
  bitlocker INTEGER NOT NULL DEFAULT 0,
  usb_locked INTEGER NOT NULL DEFAULT 0,
  last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS meetings (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  company TEXT NOT NULL DEFAULT 'General',
  room_slug TEXT NOT NULL,
  allowed_roles TEXT NOT NULL DEFAULT 'admin,level1,level2,level3',
  scheduled_at TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT 'ADMIN',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domains (
  domain TEXT PRIMARY KEY,
  ssl_expiry TEXT NOT NULL DEFAULT '',
  renewal_date TEXT NOT NULL DEFAULT '',
  dns_score INTEGER,
  last_check TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quiz_results (
  id TEXT PRIMARY KEY,
  user_name TEXT NOT NULL,
  role TEXT NOT NULL,
  score INTEGER NOT NULL,
  total INTEGER NOT NULL,
  passed INTEGER NOT NULL DEFAULT 0,
  completed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS client_billing (
  id TEXT PRIMARY KEY,
  company TEXT NOT NULL,
  plan_tier TEXT NOT NULL DEFAULT 'Founding Pilot',
  monthly_inr INTEGER NOT NULL DEFAULT 0,
  seats INTEGER NOT NULL DEFAULT 1,
  renewal_date TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Pilot',
  notes TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_state (
  id TEXT PRIMARY KEY,
  payload TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
