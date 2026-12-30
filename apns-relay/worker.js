/**
 * Poster APNs Relay — Stateless Cloudflare Worker + SQLite Durable Object Stats
 *
 * Bridges self-hosted Poster servers to Apple Push Notification service (APNs)
 * without exposing the developer's .p8 private key, and aggregates privacy-safe
 * telemetry (no message plaintext, no raw device tokens) into a SQLite-backed
 * Durable Object for automated Poster Live Card / Daily Digest / Alert reports.
 *
 * Required Secrets for APNs forwarding:
 *   - APNS_TEAM_ID        : 10-character Apple Developer Team ID
 *   - APNS_KEY_ID         : 10-character APNs Auth Key ID
 *   - APNS_BUNDLE_ID      : Target iOS App Bundle ID (e.g. me.level6.poster.ios)
 *   - APNS_PRIVATE_KEY    : Contents of AuthKey_XXXXXX.p8 (PKCS#8 PEM)
 *
 * Optional Secrets for Poster telemetry push & admin endpoints:
 *   - RELAY_PUBLIC_HOST   : Optional public relay hostname shown on monitor card
 */

const APNS_PRODUCTION_HOST = "https://api.push.apple.com";
const APNS_SANDBOX_HOST = "https://api.sandbox.push.apple.com";
const APNS_MAX_PAYLOAD_BYTES = 4096;
const APNS_JWT_REFRESH_MS = 45 * 60 * 1000;
const TOKEN_RE = /^[0-9a-fA-F]{32,256}$/;
const ALLOWED_PUSH_TYPES = new Set(["alert", "background", "liveactivity"]);
const APNS_GONE_REASONS = new Set([
  "Unregistered",
  "BadDeviceToken",
  "DeviceTokenNotForTopic",
  "TopicDisallowed",
]);

// Poster channel taxonomy (一级频道: APNS统计 [apns-stats] 📡，二级子频道使用 ASCII slug + 中文 channel_name，异常告警用 thread 做三级细分)
const PARENT_CHANNEL_NAME = "APNS统计";
const PARENT_CHANNEL_ICON = "📡";
const PARENT_CHANNEL_COLOR = "info";
const CHANNEL_LIVE_MONITOR = "apns-stats/live";
const CHANNEL_LIVE_MONITOR_NAME = "实时监控";
const CHANNEL_DAILY_DIGEST = "apns-stats/daily";
const CHANNEL_DAILY_DIGEST_NAME = "每日日报";
const CHANNEL_ALERTS = "apns-stats/alerts";
const CHANNEL_ALERTS_NAME = "异常告警";
const THREAD_ALERT_RATELIMIT = "限流保护";
const THREAD_ALERT_DELIVERY = "投递异常";

// Isolate-scoped caches
let cachedKeyFingerprint = "";
let cachedCryptoKey = null;
let cachedJwt = "";
let cachedJwtIssuedAt = 0;

// Sliding-window rate limit buckets (key -> timestamps[] within last 60s)
const tokenBuckets = new Map();
const ipBuckets = new Map();
const bindIpBuckets = new Map();
const MAX_RATE_LIMIT_BUCKETS = 10000;
const MAX_PUSH_BODY_BYTES = 16384;
const MAX_JWS_BYTES = 16384;
const GLOBAL_DAILY_HARD_LIMIT = 90000;
const MAX_DEVICES_PER_TX = 6;
const MAX_BIND_PER_IP_PER_MIN = 10;
let lastBucketPrune = 0;
let globalCircuitDayKey = "";
let globalCircuitTripped = false;

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...extraHeaders,
    },
  });
}

function b64urlEncodeBytes(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64urlEncodeString(str) {
  return b64urlEncodeBytes(new TextEncoder().encode(str));
}

function timingSafeEqual(a, b) {
  const enc = new TextEncoder();
  const ba = enc.encode(String(a || ""));
  const bb = enc.encode(String(b || ""));
  if (ba.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ba.length; i++) {
    diff |= ba[i] ^ bb[i];
  }
  return diff === 0;
}

async function shortSha256Hex(value, salt = "") {
  const input = salt ? `${salt}:${String(value || "")}` : String(value || "");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < 6; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

function parsePositiveInt(raw, fallback) {
  const n = Number.parseInt(String(raw ?? ""), 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

// Asia/Shanghai (UTC+8) date helpers for human-friendly Chinese daily/hourly stats
function cnDateParts(ms = Date.now()) {
  const d = new Date(ms + 8 * 3600 * 1000);
  const y = d.getUTCFullYear();
  const m = String(d.getUTCMonth() + 1).padStart(2, "0");
  const day = String(d.getUTCDate()).padStart(2, "0");
  const h = String(d.getUTCHours()).padStart(2, "0");
  const min = String(d.getUTCMinutes()).padStart(2, "0");
  return {
    dayKey: `${y}-${m}-${day}`,
    hourKey: `${y}-${m}-${day} ${h}`,
    hourLabel: `${h}:00`,
    timeText: `${y}-${m}-${day} ${h}:${min}`,
  };
}

function pruneBucketMap(map, windowStart) {
  for (const [k, list] of map.entries()) {
    const recent = list.filter((ts) => ts > windowStart);
    if (recent.length === 0) map.delete(k);
    else map.set(k, recent);
  }
}

function checkRateLimit(map, key, limit, nowMs) {
  const windowStart = nowMs - 60_000;
  if (nowMs - lastBucketPrune > 30_000) {
    lastBucketPrune = nowMs;
    pruneBucketMap(ipBuckets, windowStart);
    pruneBucketMap(tokenBuckets, windowStart);
    pruneBucketMap(bindIpBuckets, windowStart);
  }
  const existing = (map.get(key) || []).filter((ts) => ts > windowStart);
  if (existing.length >= limit) {
    map.set(key, existing);
    return false;
  }
  if (!map.has(key) && map.size >= MAX_RATE_LIMIT_BUCKETS) {
    pruneBucketMap(map, windowStart);
    if (map.size >= MAX_RATE_LIMIT_BUCKETS) {
      const oldestKey = map.keys().next().value;
      if (oldestKey !== undefined) map.delete(oldestKey);
    }
  }
  existing.push(nowMs);
  map.set(key, existing);
  return true;
}

function pemToPkcs8Bytes(pem) {
  const cleaned = String(pem || "")
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(cleaned);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function importApnsSigningKey(privateKeyPem) {
  const fp = `${privateKeyPem.length}:${privateKeyPem.slice(0, 32)}:${privateKeyPem.slice(-32)}`;
  if (cachedCryptoKey && cachedKeyFingerprint === fp) {
    return cachedCryptoKey;
  }
  const pkcs8 = pemToPkcs8Bytes(privateKeyPem);
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8.buffer,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  cachedCryptoKey = key;
  cachedKeyFingerprint = fp;
  return key;
}

async function getApnsJwt(env, forceRefresh = false) {
  const nowMs = Date.now();
  if (!forceRefresh && cachedJwt && nowMs - cachedJwtIssuedAt < APNS_JWT_REFRESH_MS) {
    return cachedJwt;
  }
  const header = b64urlEncodeString(JSON.stringify({ alg: "ES256", kid: env.APNS_KEY_ID.trim() }));
  const iat = Math.floor(nowMs / 1000);
  const claims = b64urlEncodeString(JSON.stringify({ iss: env.APNS_TEAM_ID.trim(), iat }));
  const signingInput = `${header}.${claims}`;

  const key = await importApnsSigningKey(env.APNS_PRIVATE_KEY);
  const sigBuf = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    new TextEncoder().encode(signingInput)
  );
  const jwt = `${signingInput}.${b64urlEncodeBytes(new Uint8Array(sigBuf))}`;
  cachedJwt = jwt;
  cachedJwtIssuedAt = nowMs;
  return jwt;
}

function isConfigured(env) {
  return Boolean(
    env.APNS_TEAM_ID &&
      env.APNS_KEY_ID &&
      env.APNS_BUNDLE_ID &&
      env.APNS_PRIVATE_KEY
  );
}

function isPosterReportConfigured(env) {
  return Boolean(
    (String(env.POSTER_REPORT_URL || "").trim() && String(env.POSTER_REPORT_KEY || "").trim()) ||
    (String(env.POSTER_REPORT_URL_2 || "").trim() && String(env.POSTER_REPORT_KEY_2 || "").trim())
  );
}

function sanitizeCollapseId(raw) {
  return String(raw || "")
    .replace(/[\r\n\x00-\x1f\x7f]+/g, "")
    .trim()
    .slice(0, 64);
}

const LIVE_ACTIVITY_ZK_APS_KEYS = [
  "event",
  "timestamp",
  "stale-date",
  "dismissal-date",
  "relevance-score",
  "attributes-type",
];
const LIVE_ACTIVITY_ZK_CS_KEYS = [
  "v",
  "template",
  "state",
  "tone",
  "icon",
  "percent",
  "updatedAt",
];
const LIVE_ACTIVITY_ZK_TIMER_KEYS = ["mode", "target", "start", "end", "paused"];
const ALERT_ZK_POSTER_KEYS = ["v", "id", "kind", "level", "privacy", "delete", "sync_badge", "hydrate_token"];
const ALERT_E2E_POSTER_KEYS = ["v", "e2e", "alg", "kid", "enc", "ct"];
const BACKGROUND_ZK_POSTER_KEYS = ["v", "id", "kind", "delete", "sync_badge"];

function isValidE2EAlertPayload(payload) {
  if (!payload || typeof payload !== "object") return false;
  const p = payload.poster;
  if (!p || typeof p !== "object") return false;
  return (
    Number(p.e2e) === 1 &&
    typeof p.kid === "string" &&
    p.kid.length > 0 &&
    p.kid.length <= 32 &&
    typeof p.enc === "string" &&
    p.enc.length >= 40 &&
    typeof p.ct === "string" &&
    p.ct.length >= 20
  );
}

function redactPayloadZeroKnowledge(payload, pushType) {
  if (!payload || typeof payload !== "object") {
    return payload;
  }
  if (pushType === "liveactivity") {
    const aps = payload.aps && typeof payload.aps === "object" ? payload.aps : null;
    if (!aps) return { aps: {} };
    const nextAps = {};
    for (const k of LIVE_ACTIVITY_ZK_APS_KEYS) {
      if (aps[k] !== undefined) nextAps[k] = aps[k];
    }
    const cs = aps["content-state"] && typeof aps["content-state"] === "object" ? aps["content-state"] : null;
    if (cs) {
      const redactedCs = {};
      for (const k of LIVE_ACTIVITY_ZK_CS_KEYS) {
        if (cs[k] !== undefined) redactedCs[k] = cs[k];
      }
      if (Object.prototype.hasOwnProperty.call(cs, "status")) redactedCs.status = "";
      if (Object.prototype.hasOwnProperty.call(cs, "summary")) redactedCs.summary = "";
      if (cs.timer && typeof cs.timer === "object") {
        const cleanTimer = {};
        for (const tk of LIVE_ACTIVITY_ZK_TIMER_KEYS) {
          if (cs.timer[tk] !== undefined) cleanTimer[tk] = cs.timer[tk];
        }
        if (Object.keys(cleanTimer).length > 0) redactedCs.timer = cleanTimer;
      }
      nextAps["content-state"] = redactedCs;
    }
    if (aps.attributes && typeof aps.attributes === "object") {
      nextAps.attributes = {
        cardKey: "",
        title: "Poster",
        channel: "",
      };
    }
    return { aps: nextAps };
  }
  const aps = payload.aps && typeof payload.aps === "object" ? payload.aps : {};
  const posterExt = payload.poster && typeof payload.poster === "object" ? payload.poster : null;
  if (pushType === "background") {
    const bgAps = { "content-available": 1 };
    if (typeof aps.badge === "number") bgAps.badge = aps.badge;
    const outBg = { aps: bgAps };
    if (posterExt) {
      const minimalBg = {};
      for (const k of BACKGROUND_ZK_POSTER_KEYS) {
        if (posterExt[k] !== undefined) minimalBg[k] = posterExt[k];
      }
      if (Object.keys(minimalBg).length > 0) outBg.poster = minimalBg;
    }
    return outBg;
  }
  if (pushType !== "alert") {
    return { aps: {} };
  }
  const nextAps = {
    alert: { title: "Poster", body: "收到一条新消息" },
    "mutable-content": 1,
  };
  if (typeof aps.badge === "number") nextAps.badge = aps.badge;
  if (aps.sound !== undefined) nextAps.sound = aps.sound;
  if (typeof aps["interruption-level"] === "string") {
    nextAps["interruption-level"] = aps["interruption-level"];
  }
  if (typeof aps["relevance-score"] === "number") {
    nextAps["relevance-score"] = aps["relevance-score"];
  }

  const out = { aps: nextAps };
  if (posterExt) {
    const keys = Number(posterExt.e2e) === 1 ? ALERT_E2E_POSTER_KEYS : ALERT_ZK_POSTER_KEYS;
    const minimalPoster = {};
    for (const k of keys) {
      if (posterExt[k] !== undefined) minimalPoster[k] = posterExt[k];
    }
    if (Object.keys(minimalPoster).length > 0) out.poster = minimalPoster;
  }
  return out;
}

function parseApnsReason(text) {
  if (!text) return "";
  try {
    const obj = JSON.parse(text);
    return typeof obj?.reason === "string" ? obj.reason.trim() : "";
  } catch {
    return "";
  }
}

// ---------------------------------------------------------------------------
// SQLite-backed Durable Object for privacy-safe APNs Relay telemetry
// ---------------------------------------------------------------------------

const STATS_FLUSH_INTERVAL_MS = 10_000;
const STATS_FLUSH_MAX_EVENTS = 200;
const LIVE_CARD_MIN_PUSH_INTERVAL_MS = 30_000;

export class RelayStatsDO {
  constructor(state) {
    this.state = state;
    this.sql = state.storage.sql;
    this._ensureSchema();
    this._pending = this._emptyPending();
    this._alarmScheduled = false;
    this._seenUniqueDay = "";
    this._seenUniques = new Set();
    this._lastPruneMs = 0;
    this._lastLiveCardPushMs = 0;
    this._todayCountDay = "";
    this._todayTotalCount = 0;
    this._recentEvents = [];
  }

  _emptyPending() {
    return {
      count: 0,
      daily: new Map(),
      hourly: new Map(),
      uniques: new Set(),
      errors: new Map(),
      countries: new Map(),
      windowBuckets: new Map(),
    };
  }

  _ensureSchema() {
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS daily_stats (
        day_key TEXT PRIMARY KEY,
        total INTEGER NOT NULL DEFAULT 0,
        ok INTEGER NOT NULL DEFAULT 0,
        failed INTEGER NOT NULL DEFAULT 0,
        rate_limited INTEGER NOT NULL DEFAULT 0,
        gone INTEGER NOT NULL DEFAULT 0,
        alert_cnt INTEGER NOT NULL DEFAULT 0,
        liveactivity_cnt INTEGER NOT NULL DEFAULT 0,
        background_cnt INTEGER NOT NULL DEFAULT 0,
        latency_sum_ms INTEGER NOT NULL DEFAULT 0,
        latency_cnt INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS hourly_stats (
        hour_key TEXT PRIMARY KEY,
        total INTEGER NOT NULL DEFAULT 0,
        ok INTEGER NOT NULL DEFAULT 0,
        failed INTEGER NOT NULL DEFAULT 0,
        rate_limited INTEGER NOT NULL DEFAULT 0,
        latency_sum_ms INTEGER NOT NULL DEFAULT 0,
        latency_cnt INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS daily_uniques (
        day_key TEXT NOT NULL,
        kind TEXT NOT NULL,
        hash TEXT NOT NULL,
        PRIMARY KEY (day_key, kind, hash)
      );
      CREATE TABLE IF NOT EXISTS error_reasons (
        day_key TEXT NOT NULL,
        reason TEXT NOT NULL,
        cnt INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day_key, reason)
      );
      CREATE TABLE IF NOT EXISTS country_stats (
        day_key TEXT NOT NULL,
        country TEXT NOT NULL,
        cnt INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day_key, country)
      );
      CREATE TABLE IF NOT EXISTS window_buckets (
        bucket_ts_ms INTEGER NOT NULL,
        reason TEXT NOT NULL,
        total INTEGER NOT NULL DEFAULT 0,
        ok INTEGER NOT NULL DEFAULT 0,
        delivery_failed INTEGER NOT NULL DEFAULT 0,
        rate_limited INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (bucket_ts_ms, reason)
      );
      CREATE INDEX IF NOT EXISTS idx_window_buckets_ts ON window_buckets(bucket_ts_ms);
      CREATE TABLE IF NOT EXISTS device_daily_quota (
        day_key TEXT NOT NULL,
        device_hash TEXT NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day_key, device_hash)
      );
      CREATE TABLE IF NOT EXISTS device_entitlements (
        device_hash TEXT PRIMARY KEY,
        tier TEXT NOT NULL DEFAULT 'free',
        expires_at_ms INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS entitlement_tx_devices (
        original_tx_id TEXT NOT NULL,
        device_hash TEXT NOT NULL,
        bound_at_ms INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (original_tx_id, device_hash)
      );
      CREATE INDEX IF NOT EXISTS idx_entitlement_tx_devices_tx ON entitlement_tx_devices(original_tx_id);
    `);
    const existingCols = new Set(
      this.sql.exec("PRAGMA table_info(daily_stats)").toArray().map((r) => String(r.name))
    );
    for (const [col, ddl] of [
      ["max_latency_ms", "INTEGER NOT NULL DEFAULT 0"],
      ["prod_cnt", "INTEGER NOT NULL DEFAULT 0"],
      ["sandbox_cnt", "INTEGER NOT NULL DEFAULT 0"],
      ["lat_b1", "INTEGER NOT NULL DEFAULT 0"],
      ["lat_b2", "INTEGER NOT NULL DEFAULT 0"],
      ["lat_b3", "INTEGER NOT NULL DEFAULT 0"],
      ["lat_b4", "INTEGER NOT NULL DEFAULT 0"],
    ]) {
      if (!existingCols.has(col)) {
        this.sql.exec(`ALTER TABLE daily_stats ADD COLUMN ${col} ${ddl}`);
      }
    }
  }

  _getTodayTotal(dayKey) {
    if (this._todayCountDay !== dayKey) {
      const row = this.sql.exec("SELECT total FROM daily_stats WHERE day_key = ?", dayKey).toArray()[0];
      const pendingDay = this._pending.daily.get(dayKey);
      this._todayCountDay = dayKey;
      this._todayTotalCount = Number(row?.total || 0) + Number(pendingDay?.total || 0);
    }
    return this._todayTotalCount;
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "POST" && url.pathname === "/record") {
      const ev = await request.json();
      this._bufferEvent(ev);
      const nowMs = Date.now();
      const todayKey = cnDateParts(nowMs).dayKey;
      const todayTotal = this._getTodayTotal(todayKey);
      const shouldPushLive = (nowMs - this._lastLiveCardPushMs) >= LIVE_CARD_MIN_PUSH_INTERVAL_MS;
      if (shouldPushLive) {
        this._lastLiveCardPushMs = nowMs;
        this._flushPending();
        return jsonResponse({ ok: true, day_key: todayKey, today_total: todayTotal, refresh_summary: this._buildSummary() });
      }
      if (this._pending.count >= STATS_FLUSH_MAX_EVENTS) {
        this._flushPending();
      } else if (!this._alarmScheduled) {
        this._alarmScheduled = true;
        await this.state.storage.setAlarm(nowMs + STATS_FLUSH_INTERVAL_MS);
      }
      return jsonResponse({ ok: true, day_key: todayKey, today_total: todayTotal });
    }
    if (request.method === "POST" && url.pathname === "/quota/check") {
      const { device_hash, push_type, global_limit } = await request.json();
      return jsonResponse(
        this._checkAndConsumeDeviceQuota(
          String(device_hash || ""),
          String(push_type || "alert"),
          Math.max(0, Math.trunc(Number(global_limit) || 0))
        )
      );
    }
    if (request.method === "POST" && url.pathname === "/entitlement/set") {
      const { device_hash, tier, expires_at_ms, original_tx_id, max_devices_per_tx } = await request.json();
      const dh = String(device_hash || "").slice(0, 16);
      const cleanTier = tier === "pro" ? "pro" : "free";
      const exp = Math.max(0, Math.trunc(Number(expires_at_ms) || 0));
      const txId = String(original_tx_id || "").trim().slice(0, 64);
      const maxDevs = Math.max(1, Math.min(20, Math.trunc(Number(max_devices_per_tx) || MAX_DEVICES_PER_TX)));
      if (!dh) return jsonResponse({ ok: false, error: "missing_device_hash" }, 400);
      if (cleanTier === "pro" && txId) {
        const alreadyBound = this.sql.exec(
          "SELECT 1 FROM entitlement_tx_devices WHERE original_tx_id = ? AND device_hash = ?",
          txId, dh
        ).toArray().length > 0;
        if (!alreadyBound) {
          const cntRow = this.sql.exec(
            "SELECT COUNT(*) AS c FROM entitlement_tx_devices WHERE original_tx_id = ?",
            txId
          ).toArray()[0];
          const boundCount = Number(cntRow?.c || 0);
          if (boundCount >= maxDevs) {
            return jsonResponse(
              { ok: false, error: "tx_device_limit_exceeded", bound_devices: boundCount, max_devices: maxDevs },
              403
            );
          }
        }
        this.sql.exec(
          `INSERT INTO entitlement_tx_devices(original_tx_id, device_hash, bound_at_ms)
           VALUES (?, ?, ?)
           ON CONFLICT(original_tx_id, device_hash) DO UPDATE SET bound_at_ms = excluded.bound_at_ms`,
          txId, dh, Date.now()
        );
      }
      this.sql.exec(
        `INSERT INTO device_entitlements(device_hash, tier, expires_at_ms, updated_at_ms)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(device_hash) DO UPDATE SET
           tier = excluded.tier,
           expires_at_ms = excluded.expires_at_ms,
           updated_at_ms = excluded.updated_at_ms`,
        dh, cleanTier, exp, Date.now()
      );
      return jsonResponse({ ok: true, tier: cleanTier, expires_at_ms: exp });
    }
    if (request.method === "GET" && url.pathname === "/summary") {
      this._flushPending();
      return jsonResponse(this._buildSummary());
    }
    return jsonResponse({ ok: false, error: "not_found" }, 404);
  }

  _checkAndConsumeDeviceQuota(deviceHash, pushType, globalLimit = 0) {
    const nowMs = Date.now();
    const { dayKey } = cnDateParts(nowMs);
    if (globalLimit > 0) {
      const todayTotal = this._getTodayTotal(dayKey);
      if (todayTotal >= globalLimit) {
        return { allowed: false, global_exceeded: true, tier: "global", used: todayTotal, limit: globalLimit };
      }
    }
    // background 静默角标/撤回不扣减用户的每日弹窗额度
    if (!deviceHash || pushType === "background") {
      return { allowed: true, tier: "free", used: 0, limit: FREE_DAILY_DEVICE_QUOTA };
    }
    const ent = this.sql.exec(
      "SELECT tier, expires_at_ms FROM device_entitlements WHERE device_hash = ?",
      deviceHash
    ).toArray()[0];
    const isPro = Boolean(
      ent &&
        String(ent.tier) === "pro" &&
        (Number(ent.expires_at_ms) === 0 || Number(ent.expires_at_ms) > nowMs)
    );
    const limit = isPro ? PRO_DAILY_DEVICE_QUOTA : FREE_DAILY_DEVICE_QUOTA;
    const row = this.sql.exec(
      "SELECT used FROM device_daily_quota WHERE day_key = ? AND device_hash = ?",
      dayKey, deviceHash
    ).toArray()[0];
    const currentUsed = Number(row?.used || 0);
    if (currentUsed >= limit) {
      return { allowed: false, tier: isPro ? "pro" : "free", used: currentUsed, limit };
    }
    this.sql.exec(
      `INSERT INTO device_daily_quota(day_key, device_hash, used) VALUES (?, ?, 1)
       ON CONFLICT(day_key, device_hash) DO UPDATE SET used = used + 1`,
      dayKey, deviceHash
    );
    return { allowed: true, tier: isPro ? "pro" : "free", used: currentUsed + 1, limit };
  }

  async alarm() {
    this._alarmScheduled = false;
    this._flushPending();
  }

  _bufferEvent(ev) {
    const nowMs = Number(ev.ts_ms) || Date.now();
    const { dayKey, hourKey } = cnDateParts(nowMs);
    const ok = ev.ok ? 1 : 0;
    const rateLimited = ev.rate_limited ? 1 : 0;
    const failed = ok ? 0 : 1;
    const gone = ev.gone ? 1 : 0;
    const ptype = String(ev.push_type || "alert");
    const alertInc = ptype === "alert" ? 1 : 0;
    const liveInc = ptype === "liveactivity" ? 1 : 0;
    const bgInc = ptype === "background" ? 1 : 0;
    const latMs = Math.max(0, Math.min(60000, Math.round(Number(ev.latency_ms) || 0)));
    const latCnt = latMs > 0 ? 1 : 0;
    const reason = String(ev.reason || "").trim().slice(0, 64);
    const isSandbox = String(ev.apns_env || "production").toLowerCase() === "sandbox";
    const prodInc = isSandbox ? 0 : 1;
    const sandboxInc = isSandbox ? 1 : 0;
    const country = String(ev.country || "").trim().toUpperCase().slice(0, 8);

    const p = this._pending;
    p.count += 1;

    let d = p.daily.get(dayKey);
    if (!d) {
      d = {
        total: 0, ok: 0, failed: 0, rate_limited: 0, gone: 0,
        alert_cnt: 0, liveactivity_cnt: 0, background_cnt: 0,
        latency_sum_ms: 0, latency_cnt: 0, max_latency_ms: 0,
        prod_cnt: 0, sandbox_cnt: 0,
        lat_b1: 0, lat_b2: 0, lat_b3: 0, lat_b4: 0,
      };
      p.daily.set(dayKey, d);
    }
    d.total += 1;
    d.ok += ok;
    d.failed += failed;
    d.rate_limited += rateLimited;
    d.gone += gone;
    d.alert_cnt += alertInc;
    d.liveactivity_cnt += liveInc;
    d.background_cnt += bgInc;
    d.latency_sum_ms += latMs;
    d.latency_cnt += latCnt;
    if (latMs > d.max_latency_ms) d.max_latency_ms = latMs;
    if (latCnt > 0) {
      if (latMs < 100) d.lat_b1 += 1;
      else if (latMs < 300) d.lat_b2 += 1;
      else if (latMs < 800) d.lat_b3 += 1;
      else d.lat_b4 += 1;
    }
    d.prod_cnt += prodInc;
    d.sandbox_cnt += sandboxInc;
    // 零隐私最近事件流水（仅记录时间/结果/环境/类型/地区/延迟，绝不含正文与完整令牌）
    const evTime = cnDateParts(nowMs).timeText.slice(11);
    const envTag = isSandbox ? "Dev" : "Prod";
    const geoTag = country || "--";
    const logLevel = ok ? "info" : (rateLimited ? "warn" : "error");
    const statusLabel = ok ? "OK" : (rateLimited ? "429" : (reason || "ERR"));
    const devTail = ev.device_hash ? `#${String(ev.device_hash).slice(0, 4)}` : "";
    this._recentEvents.push({
      ts: evTime,
      level: logLevel,
      text: `${statusLabel} · ${envTag} · ${ptype} · ${geoTag} · ${latMs}ms${devTail ? ` · ${devTail}` : ""}`,
    });
    if (this._recentEvents.length > 10) {
      this._recentEvents.splice(0, this._recentEvents.length - 10);
    }
    if (this._todayCountDay === dayKey) {
      this._todayTotalCount += 1;
    } else {
      this._todayCountDay = "";
    }

    let h = p.hourly.get(hourKey);
    if (!h) {
      h = { total: 0, ok: 0, failed: 0, rate_limited: 0, latency_sum_ms: 0, latency_cnt: 0 };
      p.hourly.set(hourKey, h);
    }
    h.total += 1;
    h.ok += ok;
    h.failed += failed;
    h.rate_limited += rateLimited;
    h.latency_sum_ms += latMs;
    h.latency_cnt += latCnt;

    if (this._seenUniqueDay !== dayKey) {
      this._seenUniqueDay = dayKey;
      this._seenUniques.clear();
    }
    if (ev.device_hash) {
      const uk = `${dayKey}|dev|${String(ev.device_hash).slice(0, 16)}`;
      if (!this._seenUniques.has(uk)) {
        p.uniques.add(uk);
      }
    }
    if (ev.ip_hash) {
      const uk = `${dayKey}|ip|${String(ev.ip_hash).slice(0, 16)}`;
      if (!this._seenUniques.has(uk)) {
        p.uniques.add(uk);
      }
    }
    if (!ok && reason) {
      const ek = `${dayKey}|${reason}`;
      p.errors.set(ek, (p.errors.get(ek) || 0) + 1);
    }
    if (country) {
      const ck = `${dayKey}|${country}`;
      p.countries.set(ck, (p.countries.get(ck) || 0) + 1);
    }

    const bucketTs = Math.floor(nowMs / STATS_FLUSH_INTERVAL_MS) * STATS_FLUSH_INTERVAL_MS;
    const deliveryFailed = (!ok && !rateLimited && reason !== "APNsRelayNotConfigured") ? 1 : 0;
    const wbReason = deliveryFailed ? (reason || "UNKNOWN") : "";
    const wk = `${bucketTs}|${wbReason}`;
    let wb = p.windowBuckets.get(wk);
    if (!wb) {
      wb = { bucketTs, reason: wbReason, total: 0, ok: 0, delivery_failed: 0, rate_limited: 0 };
      p.windowBuckets.set(wk, wb);
    }
    wb.total += 1;
    wb.ok += ok;
    wb.delivery_failed += deliveryFailed;
    wb.rate_limited += rateLimited;
  }

  _flushPending() {
    const p = this._pending;
    if (p.count === 0) return;
    this._pending = this._emptyPending();

    for (const [dayKey, d] of p.daily.entries()) {
      this.sql.exec(
        `INSERT INTO daily_stats(day_key, total, ok, failed, rate_limited, gone, alert_cnt, liveactivity_cnt, background_cnt, latency_sum_ms, latency_cnt, max_latency_ms, prod_cnt, sandbox_cnt, lat_b1, lat_b2, lat_b3, lat_b4)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(day_key) DO UPDATE SET
           total = total + excluded.total,
           ok = ok + excluded.ok,
           failed = failed + excluded.failed,
           rate_limited = rate_limited + excluded.rate_limited,
           gone = gone + excluded.gone,
           alert_cnt = alert_cnt + excluded.alert_cnt,
           liveactivity_cnt = liveactivity_cnt + excluded.liveactivity_cnt,
           background_cnt = background_cnt + excluded.background_cnt,
           latency_sum_ms = latency_sum_ms + excluded.latency_sum_ms,
           latency_cnt = latency_cnt + excluded.latency_cnt,
           max_latency_ms = MAX(max_latency_ms, excluded.max_latency_ms),
           prod_cnt = prod_cnt + excluded.prod_cnt,
           sandbox_cnt = sandbox_cnt + excluded.sandbox_cnt,
           lat_b1 = lat_b1 + excluded.lat_b1,
           lat_b2 = lat_b2 + excluded.lat_b2,
           lat_b3 = lat_b3 + excluded.lat_b3,
           lat_b4 = lat_b4 + excluded.lat_b4`,
        dayKey, d.total, d.ok, d.failed, d.rate_limited, d.gone,
        d.alert_cnt, d.liveactivity_cnt, d.background_cnt,
        d.latency_sum_ms, d.latency_cnt, d.max_latency_ms, d.prod_cnt, d.sandbox_cnt,
        d.lat_b1, d.lat_b2, d.lat_b3, d.lat_b4
      );
    }

    for (const [hourKey, h] of p.hourly.entries()) {
      this.sql.exec(
        `INSERT INTO hourly_stats(hour_key, total, ok, failed, rate_limited, latency_sum_ms, latency_cnt)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(hour_key) DO UPDATE SET
           total = total + excluded.total,
           ok = ok + excluded.ok,
           failed = failed + excluded.failed,
           rate_limited = rate_limited + excluded.rate_limited,
           latency_sum_ms = latency_sum_ms + excluded.latency_sum_ms,
           latency_cnt = latency_cnt + excluded.latency_cnt`,
        hourKey, h.total, h.ok, h.failed, h.rate_limited, h.latency_sum_ms, h.latency_cnt
      );
    }

    for (const uk of p.uniques) {
      const [dayKey, kind, hash] = uk.split("|");
      this.sql.exec(
        "INSERT OR IGNORE INTO daily_uniques(day_key, kind, hash) VALUES (?, ?, ?)",
        dayKey, kind, hash
      );
      if (dayKey === this._seenUniqueDay && this._seenUniques.size < 20000) {
        this._seenUniques.add(uk);
      }
    }

    for (const [ek, cnt] of p.errors.entries()) {
      const sep = ek.indexOf("|");
      const dayKey = ek.slice(0, sep);
      const reason = ek.slice(sep + 1);
      this.sql.exec(
        `INSERT INTO error_reasons(day_key, reason, cnt) VALUES (?, ?, ?)
         ON CONFLICT(day_key, reason) DO UPDATE SET cnt = cnt + excluded.cnt`,
        dayKey, reason, cnt
      );
    }

    for (const [ck, cnt] of p.countries.entries()) {
      const sep = ck.indexOf("|");
      const dayKey = ck.slice(0, sep);
      const country = ck.slice(sep + 1);
      this.sql.exec(
        `INSERT INTO country_stats(day_key, country, cnt) VALUES (?, ?, ?)
         ON CONFLICT(day_key, country) DO UPDATE SET cnt = cnt + excluded.cnt`,
        dayKey, country, cnt
      );
    }

    for (const wb of p.windowBuckets.values()) {
      this.sql.exec(
        `INSERT INTO window_buckets(bucket_ts_ms, reason, total, ok, delivery_failed, rate_limited)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(bucket_ts_ms, reason) DO UPDATE SET
           total = total + excluded.total,
           ok = ok + excluded.ok,
           delivery_failed = delivery_failed + excluded.delivery_failed,
           rate_limited = rate_limited + excluded.rate_limited`,
        wb.bucketTs, wb.reason, wb.total, wb.ok, wb.delivery_failed, wb.rate_limited
      );
    }

    const nowMs = Date.now();
    if (nowMs - this._lastPruneMs > 10 * 60 * 1000) {
      this._lastPruneMs = nowMs;
      const cutoffWindow = nowMs - 3600 * 1000;
      const cutoffDay = cnDateParts(nowMs - 30 * 86400 * 1000).dayKey;
      const cutoffUniqueDay = cnDateParts(nowMs - 7 * 86400 * 1000).dayKey;
      const cutoffHour = cnDateParts(nowMs - 72 * 3600 * 1000).hourKey;
      this.sql.exec("DELETE FROM window_buckets WHERE bucket_ts_ms < ?", cutoffWindow);
      this.sql.exec("DELETE FROM hourly_stats WHERE hour_key < ?", cutoffHour);
      this.sql.exec("DELETE FROM daily_uniques WHERE day_key < ?", cutoffUniqueDay);
      this.sql.exec("DELETE FROM error_reasons WHERE day_key < ?", cutoffDay);
      this.sql.exec("DELETE FROM country_stats WHERE day_key < ?", cutoffDay);
      this.sql.exec("DELETE FROM device_daily_quota WHERE day_key < ?", cutoffUniqueDay);
    }
  }

  _buildSummary() {
    const nowMs = Date.now();
    const today = cnDateParts(nowMs);
    const yesterday = cnDateParts(nowMs - 86400 * 1000);

    const readDay = (dayKey) => {
      const row = this.sql.exec("SELECT * FROM daily_stats WHERE day_key = ?", dayKey).toArray()[0];
      const devCnt = this.sql.exec(
        "SELECT COUNT(*) AS c FROM daily_uniques WHERE day_key = ? AND kind = 'dev'",
        dayKey
      ).toArray()[0]?.c || 0;
      const ipCnt = this.sql.exec(
        "SELECT COUNT(*) AS c FROM daily_uniques WHERE day_key = ? AND kind = 'ip'",
        dayKey
      ).toArray()[0]?.c || 0;
      if (!row) {
        return {
          day_key: dayKey,
          total: 0, ok: 0, failed: 0, rate_limited: 0, gone: 0,
          alert_cnt: 0, liveactivity_cnt: 0, background_cnt: 0,
          prod_cnt: 0, sandbox_cnt: 0,
          avg_latency_ms: 0, max_latency_ms: 0, p95_latency_ms: 0,
          lat_buckets: { b1: 0, b2: 0, b3: 0, b4: 0 },
          unique_devices: Number(devCnt), unique_nodes: Number(ipCnt),
        };
      }
      const b1 = Number(row.lat_b1 || 0);
      const b2 = Number(row.lat_b2 || 0);
      const b3 = Number(row.lat_b3 || 0);
      const b4 = Number(row.lat_b4 || 0);
      const bSum = b1 + b2 + b3 + b4;
      const avgLat = row.latency_cnt ? Math.round(Number(row.latency_sum_ms) / Number(row.latency_cnt)) : 0;
      const maxLat = Number(row.max_latency_ms || 0);
      let p95Est = avgLat;
      if (bSum > 0) {
        const target = bSum * 0.95;
        if (b1 >= target) p95Est = Math.min(maxLat || 95, 95);
        else if (b1 + b2 >= target) p95Est = Math.min(maxLat || 280, 280);
        else if (b1 + b2 + b3 >= target) p95Est = Math.min(maxLat || 750, 750);
        else p95Est = Math.max(800, maxLat);
      }
      return {
        day_key: dayKey,
        total: Number(row.total || 0),
        ok: Number(row.ok || 0),
        failed: Number(row.failed || 0),
        rate_limited: Number(row.rate_limited || 0),
        gone: Number(row.gone || 0),
        alert_cnt: Number(row.alert_cnt || 0),
        liveactivity_cnt: Number(row.liveactivity_cnt || 0),
        background_cnt: Number(row.background_cnt || 0),
        prod_cnt: Number(row.prod_cnt || 0),
        sandbox_cnt: Number(row.sandbox_cnt || 0),
        avg_latency_ms: avgLat,
        max_latency_ms: maxLat,
        p95_latency_ms: p95Est,
        lat_buckets: { b1, b2, b3, b4 },
        unique_devices: Number(devCnt),
        unique_nodes: Number(ipCnt),
      };
    };

    const todayStats = readDay(today.dayKey);
    const yesterdayStats = readDay(yesterday.dayKey);

    const allRow = this.sql.exec(
      "SELECT COALESCE(SUM(total), 0) AS total, COALESCE(SUM(ok), 0) AS ok FROM daily_stats"
    ).toArray()[0] || { total: 0, ok: 0 };

    // Last 24 hours buckets in Asia/Shanghai time
    const hourlyMap = new Map();
    for (const r of this.sql.exec("SELECT * FROM hourly_stats ORDER BY hour_key DESC LIMIT 48").toArray()) {
      hourlyMap.set(String(r.hour_key), r);
    }
    const last24h = [];
    for (let i = 23; i >= 0; i--) {
      const p = cnDateParts(nowMs - i * 3600 * 1000);
      const r = hourlyMap.get(p.hourKey);
      const latCnt = Number(r?.latency_cnt || 0);
      const avgLat = latCnt > 0 ? Math.round(Number(r?.latency_sum_ms || 0) / latCnt) : 0;
      last24h.push({
        hour_key: p.hourKey,
        label: p.hourLabel,
        total: Number(r?.total || 0),
        ok: Number(r?.ok || 0),
        failed: Number(r?.failed || 0),
        avg_latency_ms: avgLat,
      });
    }

    const proDevicesCnt = Number(
      this.sql.exec(
        "SELECT COUNT(*) AS c FROM device_entitlements WHERE tier = 'pro' AND (expires_at_ms = 0 OR expires_at_ms > ?)",
        nowMs
      ).toArray()[0]?.c || 0
    );
    const quotaDevicesToday = Number(
      this.sql.exec(
        "SELECT COUNT(*) AS c FROM device_daily_quota WHERE day_key = ? AND used > 0",
        today.dayKey
      ).toArray()[0]?.c || 0
    );

    // Recent 7 days table
    const recentDays = [];
    for (let i = 0; i < 7; i++) {
      const dk = cnDateParts(nowMs - i * 86400 * 1000).dayKey;
      const d = readDay(dk);
      if (i === 0 || d.total > 0) recentDays.push(d);
    }

    // Top error reasons & source countries today
    const topErrors = this.sql.exec(
      "SELECT reason, cnt FROM error_reasons WHERE day_key = ? ORDER BY cnt DESC LIMIT 6",
      today.dayKey
    ).toArray().map((r) => ({ reason: String(r.reason), count: Number(r.cnt) }));

    const topCountries = this.sql.exec(
      "SELECT country, cnt FROM country_stats WHERE day_key = ? ORDER BY cnt DESC LIMIT 8",
      today.dayKey
    ).toArray().map((r) => ({ country: String(r.country), count: Number(r.cnt) }));

    // Last 15 minutes window for anomaly alerts (read from 10s aggregated window_buckets)
    const wStart = nowMs - 15 * 60 * 1000;
    const wRow = this.sql.exec(
      `SELECT COALESCE(SUM(total), 0) AS total,
              COALESCE(SUM(ok), 0) AS ok,
              COALESCE(SUM(delivery_failed), 0) AS delivery_failed,
              COALESCE(SUM(rate_limited), 0) AS rate_limited
       FROM window_buckets WHERE bucket_ts_ms >= ?`,
      wStart
    ).toArray()[0] || { total: 0, ok: 0, delivery_failed: 0, rate_limited: 0 };

    const wTopErr = this.sql.exec(
      `SELECT reason, SUM(delivery_failed) AS cnt FROM window_buckets
       WHERE bucket_ts_ms >= ? AND delivery_failed > 0 AND reason != ''
       GROUP BY reason ORDER BY cnt DESC LIMIT 4`,
      wStart
    ).toArray().map((r) => ({ reason: String(r.reason), count: Number(r.cnt) }));

    return {
      generated_at: today.timeText,
      today: todayStats,
      yesterday: yesterdayStats,
      all_time: { total: Number(allRow.total || 0), ok: Number(allRow.ok || 0) },
      last_24h: last24h,
      recent_days: recentDays,
      top_errors_today: topErrors,
      top_countries_today: topCountries,
      entitlements: {
        pro_devices: proDevicesCnt,
        quota_devices_today: quotaDevicesToday,
      },
      recent_events: this._recentEvents.slice(-8),
      last_15m: {
        total: Number(wRow.total || 0),
        ok: Number(wRow.ok || 0),
        delivery_failed: Number(wRow.delivery_failed || 0),
        rate_limited: Number(wRow.rate_limited || 0),
        top_errors: wTopErr,
      },
    };
  }
}

// ---------------------------------------------------------------------------
// Stats helpers & Poster reporting (Live Card, Daily Digest, Alerts)
// ---------------------------------------------------------------------------

function getStatsStub(env) {
  if (!env.RELAY_STATS) return null;
  const id = env.RELAY_STATS.idFromName("global");
  return env.RELAY_STATS.get(id);
}

function recordTelemetryAsync(env, ctx, ev) {
  const stub = getStatsStub(env);
  if (!stub) return;
  const task = (async () => {
    try {
      const resp = await stub.fetch("https://stats.internal/record", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ts_ms: Date.now(), ...ev }),
      });
      if (resp.ok) {
        const data = await resp.json().catch(() => null);
        if (data && data.day_key && Number.isFinite(Number(data.today_total))) {
          const hardLimit = parsePositiveInt(env.GLOBAL_DAILY_HARD_LIMIT, GLOBAL_DAILY_HARD_LIMIT);
          globalCircuitDayKey = String(data.day_key);
          globalCircuitTripped = Number(data.today_total) >= hardLimit;
        }
        if (data && data.refresh_summary && isPosterReportConfigured(env)) {
          await pushLiveMonitorCard(env, data.refresh_summary);
        }
      }
    } catch {
      // 监控遥测与卡片刷新异常绝不影响主推送链路
    }
  })();
  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(task);
  }
}

async function fetchStatsSummary(env) {
  const stub = getStatsStub(env);
  if (!stub) return null;
  const resp = await stub.fetch("https://stats.internal/summary");
  if (!resp.ok) return null;
  return resp.json();
}

function pctText(ok, total) {
  if (!total) return "100%";
  return `${((ok / total) * 100).toFixed(1)}%`;
}

function deltaText(todayVal, yesterdayVal) {
  if (!yesterdayVal) return todayVal > 0 ? `+${todayVal}` : "持平";
  const diff = todayVal - yesterdayVal;
  const pct = ((diff / yesterdayVal) * 100).toFixed(1);
  return diff >= 0 ? `+${pct}%` : `${pct}%`;
}

async function sendToPosterSingle(baseUrl, pushKey, method, path, body) {
  const cleanUrl = String(baseUrl || "").trim().replace(/\/+$/, "");
  const cleanKey = String(pushKey || "").trim();
  if (!cleanUrl || !cleanKey) {
    return { ok: false, skipped: true, reason: "poster_report_not_configured" };
  }
  const resp = await fetch(`${cleanUrl}${path}`, {
    method,
    headers: {
      "content-type": "application/json",
      "x-poster-key": cleanKey,
    },
    body: JSON.stringify(body),
  });
  const text = (await resp.text()).slice(0, 300);
  return { ok: resp.ok, status: resp.status, body: text };
}

async function sendToPoster(env, method, path, body) {
  const targets = [];
  const u1 = String(env.POSTER_REPORT_URL || "").trim();
  const k1 = String(env.POSTER_REPORT_KEY || "").trim();
  if (u1 && k1) targets.push([u1, k1]);
  const u2 = String(env.POSTER_REPORT_URL_2 || "").trim();
  const k2 = String(env.POSTER_REPORT_KEY_2 || "").trim();
  if (u2 && k2) targets.push([u2, k2]);
  if (targets.length === 0) {
    return { ok: false, skipped: true, reason: "poster_report_not_configured" };
  }
  const results = await Promise.all(
    targets.map(([u, k]) =>
      sendToPosterSingle(u, k, method, path, body).catch((e) => ({
        ok: false,
        status: 0,
        body: String(e && e.message ? e.message : e).slice(0, 200),
      }))
    )
  );
  const primary = results[0];
  if (results.length === 1) return primary;
  return { ok: results.some((r) => r.ok), status: primary.status, results };
}

const COUNTRY_LABELS = {
  CN: "中国", HK: "中国香港", TW: "中国台湾", MO: "中国澳门",
  JP: "日本", KR: "韩国", SG: "新加坡", US: "美国",
  GB: "英国", DE: "德国", FR: "法国", CA: "加拿大",
  AU: "澳大利亚", NL: "荷兰", IN: "印度", RU: "俄罗斯",
};

function formatCountryLabel(code) {
  const c = String(code || "").toUpperCase();
  const zh = COUNTRY_LABELS[c];
  return zh ? `${c} ${zh}` : (c || "未知");
}

const FREE_TIER_DAILY_ESTIMATE = 100000;
const FREE_DAILY_DEVICE_QUOTA = 20;
const PRO_DAILY_DEVICE_QUOTA = 1000;

async function pushLiveMonitorCard(env, summary) {
  const t = summary.today;
  const y = summary.yesterday;
  const w15 = summary.last_15m || { total: 0, ok: 0, delivery_failed: 0, rate_limited: 0, top_errors: [] };
  const ent = summary.entitlements || { pro_devices: 0, quota_devices_today: 0 };
  const configured = isConfigured(env);
  const successRateNum = t.total > 0 ? Number(((t.ok / t.total) * 100).toFixed(1)) : 100.0;
  const successRate = `${successRateNum.toFixed(1)}%`;
  const quotaPct = Math.min(100, Number(((t.total / FREE_TIER_DAILY_ESTIMATE) * 100).toFixed(2)));
  const hardLimit = parsePositiveInt(env.GLOBAL_DAILY_HARD_LIMIT, GLOBAL_DAILY_HARD_LIMIT);
  const circuitPct = Math.min(100, Number(((t.total / Math.max(1, hardLimit)) * 100).toFixed(1)));
  const statusBadge = !configured
    ? "待填 Apple .p8"
    : (t.failed > 0 && t.ok === 0 ? "投递异常" : (w15.delivery_failed >= 3 ? "波动告警" : "运行正常"));
  const cardState = !configured ? "paused" : (t.failed > 0 && t.ok === 0 ? "failed" : "live");

  const statusPoints24h = summary.last_24h.map((h) => {
    if (h.total === 0) return "empty";
    const failRatio = h.failed / h.total;
    if (failRatio === 0) return "ok";
    if (failRatio < 0.2) return "warn";
    return "down";
  });
  const sum24Total = summary.last_24h.reduce((acc, h) => acc + h.total, 0);
  const sum24Ok = summary.last_24h.reduce((acc, h) => acc + h.ok, 0);
  const uptime24h = pctText(sum24Ok, sum24Total);
  const history24hPoints = summary.last_24h.map((x) => x.total);
  const latency24hPoints = summary.last_24h.map((x) => Number(x.avg_latency_ms || 0));
  const hasLatencySeries = latency24hPoints.some((v) => v > 0);
  const p95Lat = Number(t.p95_latency_ms || t.avg_latency_ms || 0);

  const todayDelta = (t.total === 0 && y.total > 0)
    ? `昨日 ${y.total} 次`
    : deltaText(t.total, y.total);
  const todayDeltaTone = t.total >= y.total ? "success" : "neutral";

  const blocks = [
    // ① 顶部旗舰大字 KPI + 24h 迷你趋势线（实时卡封面 & 灵动岛/小组件核心视觉锚点）
    {
      id: "hero_relay",
      type: "hero_kpi",
      label: "今日 APNs 转发",
      value: String(t.total),
      unit: "次",
      badge: statusBadge,
      delta: todayDelta,
      delta_tone: todayDeltaTone,
      caption: `成功率 ${successRate} · 均延 ${t.avg_latency_ms}ms · P95 ≈ ${p95Lat}ms · 近15m ${w15.total}次`,
      tone: cardState === "failed" ? "danger" : (w15.delivery_failed > 0 ? "warning" : "accent"),
      sparkline: history24hPoints,
    },
    // ② 基础 2×2 核心指标卡（免费版与 Pro 列表均原生清晰呈现）
    {
      id: "metrics_core",
      type: "metrics",
      items: [
        {
          key: "last15m",
          label: "近 15 分钟",
          value: String(w15.total),
          unit: "次",
          delta: w15.delivery_failed > 0 ? `失败 ${w15.delivery_failed}` : "0 异常",
          tone: w15.delivery_failed > 0 ? "danger" : "success",
        },
        {
          key: "last24h",
          label: "近 24 小时",
          value: String(sum24Total),
          unit: "次",
          delta: `可用 ${uptime24h}`,
          tone: sum24Ok === sum24Total ? "success" : "warning",
        },
        {
          key: "devices",
          label: "活跃设备 / 节点",
          value: `${t.unique_devices} / ${t.unique_nodes}`,
          delta: ent.pro_devices > 0 ? `Pro ${ent.pro_devices} 台` : `累计 ${summary.all_time.total}`,
          tone: "info",
        },
        {
          key: "latency",
          label: "均延 / 峰值",
          value: `${t.avg_latency_ms}/${t.max_latency_ms || 0}`,
          unit: "ms",
          delta: `额度 ${quotaPct}%`,
          tone: t.avg_latency_ms > 500 ? "warning" : "neutral",
        },
      ],
    },
    // ③ 24 小时逐小时通道健康胶囊条（直接外露，一眼看清过去 24h 稳定性）
    {
      id: "health_24h",
      type: "status_strip",
      title: "近 24h 通道健康",
      uptime: uptime24h,
      latency: `${t.avg_latency_ms} ms`,
      tone: t.failed === 0 ? "success" : (t.ok > 0 ? "warning" : "danger"),
      start_label: summary.last_24h[0]?.label || "24h前",
      end_label: "现在",
      points: statusPoints24h,
    },

    // ==================== 详情页完整运维大屏（display: "detail"） ====================

    // ④ 实时服务组件状态矩阵（2×2 节点健康）
    {
      id: "sec_nodes",
      type: "section",
      display: "detail",
      title: "核心链路与组件状态",
      icon: "cpu",
      tone: "info",
    },
    {
      id: "relay_nodes",
      type: "node_grid",
      display: "detail",
      columns: 2,
      items: [
        {
          name: "APNs 签发引擎",
          status: !configured ? "warn" : (w15.delivery_failed > 0 ? "warn" : "ok"),
          value: configured ? `${t.avg_latency_ms} ms` : "未配置",
          sub: configured ? `P95 ≈ ${p95Lat}ms · 峰值 ${t.max_latency_ms || 0}ms` : "待写入 .p8 Secrets",
        },
        {
          name: "Production 通道",
          status: (t.prod_cnt || 0) > 0 ? "ok" : "idle",
          value: `${t.prod_cnt || 0} 次`,
          sub: t.total > 0 ? `占比 ${pctText(t.prod_cnt || 0, t.total)}` : "今日暂无生产流量",
        },
        {
          name: "Sandbox 通道",
          status: (t.sandbox_cnt || 0) > 0 ? "ok" : "idle",
          value: `${t.sandbox_cnt || 0} 次`,
          sub: t.total > 0 ? `占比 ${pctText(t.sandbox_cnt || 0, t.total)}` : "今日暂无调试流量",
        },
        {
          name: "日熔断安全水位",
          status: circuitPct >= 85 ? "down" : (circuitPct >= 60 ? "warn" : "ok"),
          value: `${circuitPct}%`,
          sub: `${t.total} / ${hardLimit} 熔断线`,
        },
      ],
    },
    // ⑤ 3 列 6 项深度运维指标网格
    {
      id: "kpi_detail",
      type: "stat_grid",
      display: "detail",
      columns: 3,
      items: [
        { label: "今日成功", value: String(t.ok), tone: "success" },
        { label: "今日失败", value: String(t.failed), tone: t.failed > 0 ? "danger" : "neutral" },
        { label: "触发限流", value: String(t.rate_limited), tone: t.rate_limited > 0 ? "warning" : "neutral" },
        { label: "失效清理(410)", value: String(t.gone), tone: "neutral" },
        { label: "Pro 绑定设备", value: String(ent.pro_devices), tone: ent.pro_devices > 0 ? "accent" : "neutral" },
        { label: "累计总转发", value: String(summary.all_time.total), sub: `成功 ${summary.all_time.ok}`, tone: "info" },
      ],
    },
    // ⑥ 24 小时吞吐与失败面积图
    {
      id: "sec_trends",
      type: "section",
      display: "detail",
      title: "24 小时流量与延迟趋势",
      icon: "chart.xyaxis.line",
      tone: "accent",
    },
    {
      id: "trend_24h",
      type: "chart",
      display: "detail",
      title: "逐小时推送吞吐（成功 / 失败）",
      kind: "area",
      smooth: true,
      show_grid: true,
      x_labels: summary.last_24h.map((x) => x.label),
      series: [
        { name: "总推送", values: history24hPoints, tone: "info" },
        { name: "失败", values: summary.last_24h.map((x) => x.failed), tone: "danger" },
      ],
    },
  ];

  // ⑦ 24 小时 APNs 响应延迟折线图（有延迟数据时展示）
  if (hasLatencySeries) {
    blocks.push({
      id: "latency_24h",
      type: "chart",
      display: "detail",
      title: "逐小时 APNs 平均响应延迟（ms）",
      kind: "line",
      smooth: true,
      show_grid: true,
      x_labels: summary.last_24h.map((x) => x.label),
      series: [
        { name: "平均延迟(ms)", values: latency24hPoints, tone: "warning" },
      ],
    });
  }

  // ⑧ 同心双环：投递质量 + Cloudflare 日免费额度水位
  blocks.push({
    id: "quota_rings",
    type: "rings",
    display: "detail",
    style: "concentric",
    header: "SLA 达标率与免费额度水位",
    rings: [
      { label: "投递成功率", value: successRateNum, max: 100, tone: t.failed === 0 ? "success" : "warning" },
      { label: "日免费额度", value: quotaPct, max: 100, tone: quotaPct >= 80 ? "danger" : "info" },
    ],
    stats: [
      { label: "今日总量", value: String(t.total), tone: "info" },
      { label: "近24h总量", value: String(sum24Total), tone: "neutral" },
      { label: "活跃设备", value: String(t.unique_devices), tone: "success" },
      { label: "活跃节点", value: String(t.unique_nodes), tone: "neutral" },
    ],
  });

  // ⑨ 推送类型甜甜圈 + 响应延迟分桶 + 环境占比
  const typeTotal = t.alert_cnt + t.liveactivity_cnt + t.background_cnt;
  const envTotal = (t.prod_cnt || 0) + (t.sandbox_cnt || 0);
  const lb = t.lat_buckets || { b1: 0, b2: 0, b3: 0, b4: 0 };
  const latBucketTotal = lb.b1 + lb.b2 + lb.b3 + lb.b4;

  if (typeTotal > 0 || envTotal > 0 || latBucketTotal > 0) {
    blocks.push({
      id: "sec_mix",
      type: "section",
      display: "detail",
      title: "构成分布与延迟分桶",
      icon: "chart.pie.fill",
      tone: "info",
    });
  }
  if (typeTotal > 0) {
    blocks.push({
      id: "type_donut",
      type: "donut",
      display: "detail",
      title: "今日推送类型分布",
      center_text: String(typeTotal),
      center_sub: "今日总计",
      items: [
        { label: "普通通知", value: t.alert_cnt, display: `${t.alert_cnt} 次`, tone: "info" },
        { label: "灵动岛", value: t.liveactivity_cnt, display: `${t.liveactivity_cnt} 次`, tone: "success" },
        { label: "静默角标", value: t.background_cnt, display: `${t.background_cnt} 次`, tone: "neutral" },
      ].filter((s) => s.value > 0),
    });
  }
  if (latBucketTotal > 0) {
    blocks.push({
      id: "latency_buckets",
      type: "bar_stack",
      display: "detail",
      title: "APNs 响应延迟分桶",
      show_legend: true,
      segments: [
        { label: "<100ms", value: lb.b1, tone: "success" },
        { label: "100-300ms", value: lb.b2, tone: "info" },
        { label: "300-800ms", value: lb.b3, tone: "warning" },
        { label: "≥800ms", value: lb.b4, tone: "danger" },
      ].filter((s) => s.value > 0),
    });
  }
  if (envTotal > 0) {
    blocks.push({
      id: "env_mix",
      type: "bar_stack",
      display: "detail",
      title: "APNs 环境占比",
      show_legend: true,
      segments: [
        { label: "Production", value: t.prod_cnt || 0, tone: "success" },
        { label: "Sandbox", value: t.sandbox_cnt || 0, tone: "warning" },
      ].filter((s) => s.value > 0),
    });
  }

  // ⑩ 来源地区与异常诊断
  const countries = summary.top_countries_today || [];
  if (countries.length > 0) {
    const maxCountry = Math.max(1, countries[0].count);
    blocks.push({
      id: "country_rank",
      type: "rank_bars",
      display: "detail",
      title: "今日来源地区分布",
      items: countries.map((c) => ({
        label: formatCountryLabel(c.country),
        value: c.count,
        max: maxCountry,
        display: `${c.count} 次`,
        tone: "info",
      })),
    });
  }

  const errors = summary.top_errors_today || [];
  if (errors.length > 0) {
    const maxErr = Math.max(1, errors[0].count);
    blocks.push({
      id: "error_rank",
      type: "rank_bars",
      display: "detail",
      title: "今日错误原因排行",
      items: errors.map((e) => ({
        label: e.reason,
        value: e.count,
        max: maxErr,
        display: `${e.count} 次`,
        tone: e.reason.includes("RateLimit") ? "warning" : "danger",
      })),
    });
  } else {
    blocks.push({
      id: "error_ok",
      type: "callout",
      display: "detail",
      title: "投递健康诊断",
      text: "今日暂未记录到投递失败或限流异常，APNs 通道处于最佳状态。",
      tone: "success",
      icon: "checkmark.shield.fill",
    });
  }

  // ⑪ 最近转发实时流水（脱敏终端日志）
  const recentEvents = summary.recent_events || [];
  if (recentEvents.length > 0) {
    blocks.push({
      id: "sec_logs",
      type: "section",
      display: "detail",
      title: "最近转发流水（零隐私脱敏）",
      icon: "terminal",
      tone: "neutral",
    });
    blocks.push({
      id: "recent_log_tail",
      type: "log_tail",
      display: "detail",
      max_lines: 8,
      lines: recentEvents,
    });
  }

  // ⑫ 近 7 日运行台账
  if (summary.recent_days.length > 0) {
    blocks.push({
      id: "sec_history",
      type: "section",
      display: "detail",
      title: "近 7 日运行台账",
      icon: "calendar",
      tone: "neutral",
    });
    blocks.push({
      id: "recent_days",
      type: "table",
      display: "detail",
      dense: true,
      columns: [
        { label: "日期", align: "left" },
        { label: "总量", align: "right" },
        { label: "成功率", align: "right" },
        { label: "失败", align: "right" },
        { label: "设备", align: "right" },
        { label: "均延", align: "right" },
      ],
      rows: summary.recent_days.map((d) => [
        d.day_key.slice(5),
        String(d.total),
        pctText(d.ok, d.total),
        String(d.failed),
        String(d.unique_devices),
        `${d.avg_latency_ms}ms`,
      ]),
    });
  }

  // ⑬ 节点配置摘要
  const maxPerTok = parsePositiveInt(env.MAX_PER_TOKEN_PER_MIN, 60);
  const maxPerIp = parsePositiveInt(env.MAX_PER_IP_PER_MIN, 240);
  const strictZk = ["1", "true", "yes", "on"].includes(
    String(env.STRICT_ZERO_KNOWLEDGE || "").trim().toLowerCase()
  );
  const enforceQuota = ["1", "true", "yes", "on"].includes(
    String(env.ENFORCE_DEVICE_QUOTA || "").trim().toLowerCase()
  );
  blocks.push({
    id: "runtime_info",
    type: "callout",
    display: "detail",
    title: "中继节点参数",
    text: [
      `网关：${String(env.RELAY_PUBLIC_HOST || "apns-relay.example.com").trim()}`,
      `凭据：${configured ? `已激活 (${String(env.APNS_BUNDLE_ID || "").trim()})` : "待写入 Apple .p8 Secrets"}`,
      `限流：单设备 ${maxPerTok}/min · 单节点 ${maxPerIp}/min · 严格脱敏 ${strictZk ? "开启" : "关闭"}`,
      `配额：日上限控制 ${enforceQuota ? `开启 (${FREE_DAILY_DEVICE_QUOTA}/${PRO_DAILY_DEVICE_QUOTA})` : "观察模式"} · 已绑 Pro ${ent.pro_devices} 台 · 熔断线 ${hardLimit}/天`,
    ].join("\n"),
    tone: configured ? "info" : "warning",
    icon: "server.rack",
  });

  const payload = {
    title: "APNs 中继实时监控",
    subtitle: `${statusBadge} · 成功率 ${successRate} · 均延 ${t.avg_latency_ms}ms`,
    summary: `今日 ${t.total} 次（近15m ${w15.total}次）· 成功率 ${successRate} · 均延 ${t.avg_latency_ms}ms / P95 ≈ ${p95Lat}ms · 活跃 ${t.unique_devices} 设备`,
    channel: CHANNEL_LIVE_MONITOR,
    channel_name: CHANNEL_LIVE_MONITOR_NAME,
    channel_icon: "📊",
    parent_channel_name: PARENT_CHANNEL_NAME,
    parent_channel_icon: PARENT_CHANNEL_ICON,
    parent_channel_color: PARENT_CHANNEL_COLOR,
    card_mode: "persistent",
    card_state: cardState,
    notify: false,
    level: "passive",
    tags: ["apns-relay", "cloudflare"],
    surface: {
      enabled: true,
      live_activity: "manual",
      template: "metric",
      block_id: "hero_relay",
    },
    history: history24hPoints.length >= 2 ? { last24h: history24hPoints } : undefined,
    blocks,
  };
  return sendToPoster(env, "PUT", "/api/v1/cards/apns-relay-live", payload);
}

async function pushDailyDigest(env, summary) {
  const t = summary.today;
  const y = summary.yesterday;
  const successRate = pctText(t.ok, t.total);
  const errLines = summary.top_errors_today.length
    ? summary.top_errors_today.map((e) => `- \`${e.reason}\`：${e.count} 次`).join("\n")
    : "- 今日无投递错误";
  const geoLines = (summary.top_countries_today || []).length
    ? summary.top_countries_today.map((c) => `${formatCountryLabel(c.country)} ${c.count}`).join(" · ")
    : "暂无";
  const quotaPct = Math.min(100, Number(((t.total / FREE_TIER_DAILY_ESTIMATE) * 100).toFixed(2)));

  const body = [
    `### ${t.day_key} APNs 中继运行汇总`,
    `- **今日推送**：${t.total} 次（环比昨日 ${deltaText(t.total, y.total)}，累计 ${summary.all_time.total} 次）`,
    `- **投递质量**：成功 ${t.ok} / 失败 ${t.failed}（成功率 ${successRate}），均延 ${t.avg_latency_ms} ms / 峰值 ${t.max_latency_ms || 0} ms`,
    `- **免费额度**：今日估算占用 ${quotaPct}%（${t.total}/${FREE_TIER_DAILY_ESTIMATE}）`,
    `- **生态活跃**：活跃设备 ${t.unique_devices} 台，活跃自建节点 ${t.unique_nodes} 个`,
    `- **类型与环境**：普通通知 ${t.alert_cnt} · 灵动岛 ${t.liveactivity_cnt} · 静默角标 ${t.background_cnt}（Prod ${t.prod_cnt || 0} / Sandbox ${t.sandbox_cnt || 0}）`,
    `- **来源地区**：${geoLines}`,
    `- **限流与清理**：触发限流 ${t.rate_limited} 次，失效 Token（410/Gone）${t.gone} 次`,
    "",
    "### 错误分布",
    errLines,
  ].join("\n");

  return sendToPoster(env, "POST", "/api/v1/push", {
    title: `APNs 中继日报 (${t.day_key})`,
    subtitle: `今日 ${t.total} 次 · 成功率 ${successRate} · 活跃设备 ${t.unique_devices}`,
    body,
    channel: CHANNEL_DAILY_DIGEST,
    channel_name: CHANNEL_DAILY_DIGEST_NAME,
    channel_icon: "📅",
    parent_channel_name: PARENT_CHANNEL_NAME,
    parent_channel_icon: PARENT_CHANNEL_ICON,
    parent_channel_color: PARENT_CHANNEL_COLOR,
    level: "active",
    tags: ["apns-relay", "daily-digest"],
    blocks: [
      {
        type: "stat_grid",
        columns: 2,
        items: [
          { label: "今日总量", value: String(t.total), delta: deltaText(t.total, y.total), tone: "info" },
          { label: "成功率", value: successRate, tone: t.failed === 0 ? "success" : "warning" },
          { label: "活跃设备", value: String(t.unique_devices), tone: "neutral" },
          { label: "活跃节点", value: String(t.unique_nodes), tone: "neutral" },
        ],
      },
    ],
  });
}

async function checkAndPushAlerts(env, summary) {
  if (!isConfigured(env)) return [];
  const w = summary.last_15m;
  const results = [];

  if (w.rate_limited >= 10) {
    results.push(
      await sendToPoster(env, "POST", "/api/v1/push", {
        title: "APNs 中继限流告警",
        subtitle: `近 15 分钟触发限流 ${w.rate_limited} 次`,
        body: `近 15 分钟内 APNs 中继共拦截 **${w.rate_limited}** 次超频请求（总请求 ${w.total} 次），请留意是否存在异常节点刷量。`,
        channel: CHANNEL_ALERTS,
        channel_name: CHANNEL_ALERTS_NAME,
        channel_icon: "🚨",
        parent_channel_name: PARENT_CHANNEL_NAME,
        parent_channel_icon: PARENT_CHANNEL_ICON,
        parent_channel_color: PARENT_CHANNEL_COLOR,
        thread: THREAD_ALERT_RATELIMIT,
        level: "timeSensitive",
        tags: ["apns-relay", "rate-limit"],
      })
    );
  }

  const effectiveTotal = Math.max(1, w.ok + w.delivery_failed);
  const failRatio = w.delivery_failed / effectiveTotal;
  if (w.delivery_failed >= 5 && failRatio >= 0.2) {
    const reasonsText = w.top_errors.length
      ? w.top_errors.map((e) => `- \`${e.reason}\`：${e.count} 次`).join("\n")
      : "- 详见 Worker 日志";
    results.push(
      await sendToPoster(env, "POST", "/api/v1/push", {
        title: "APNs 中继投递异常告警",
        subtitle: `近 15 分钟失败 ${w.delivery_failed} 次（失败率 ${(failRatio * 100).toFixed(1)}%）`,
        body: `近 15 分钟内 Apple APNs 投递失败 **${w.delivery_failed}** 次：\n\n${reasonsText}`,
        channel: CHANNEL_ALERTS,
        channel_name: CHANNEL_ALERTS_NAME,
        channel_icon: "🚨",
        parent_channel_name: PARENT_CHANNEL_NAME,
        parent_channel_icon: PARENT_CHANNEL_ICON,
        parent_channel_color: PARENT_CHANNEL_COLOR,
        thread: THREAD_ALERT_DELIVERY,
        level: "timeSensitive",
        tags: ["apns-relay", "delivery-error"],
      })
    );
  }
  return results;
}

// ---------------------------------------------------------------------------
// Core APNs forwarding handler
// ---------------------------------------------------------------------------

async function handlePush(request, env, ctx) {
  const startMs = Date.now();
  const todayKey = cnDateParts(startMs).dayKey;
  const clientIp = request.headers.get("cf-connecting-ip") || "unknown";
  const country = String(request.cf?.country || "").trim().toUpperCase();
  const baseIpSalt = String(env.TELEMETRY_HASH_SALT || "poster-relay-ip-v2").trim();
  // 按日轮换 IP 哈希盐值，避免跨日关联与离线彩虹表反推 IPv4
  const ipHash = await shortSha256Hex(clientIp, `${baseIpSalt}:${todayKey}`);

  if (!isConfigured(env)) {
    recordTelemetryAsync(env, ctx, {
      ok: false, rate_limited: false, gone: false, push_type: "alert",
      reason: "APNsRelayNotConfigured", latency_ms: Date.now() - startMs, ip_hash: ipHash, country,
    });
    return jsonResponse(
      {
        ok: false,
        status: 503,
        gone: false,
        reason: "APNsRelayNotConfigured",
        apns_id: "",
        error: "APNs Relay 尚未配置 Apple .p8 凭据 Secrets",
      },
      503
    );
  }

  const requireAuth = ["1", "true", "yes", "on"].includes(
    String(env.REQUIRE_RELAY_AUTH || "").trim().toLowerCase()
  );
  const requiredAuth = String(env.RELAY_AUTH_TOKEN || "").trim();
  if (requireAuth && !requiredAuth) {
    return jsonResponse(
      {
        ok: false,
        status: 503,
        gone: false,
        reason: "RelayAuthNotConfigured",
        apns_id: "",
        error: "中继已开启强制鉴权 (REQUIRE_RELAY_AUTH=1)，但尚未配置 RELAY_AUTH_TOKEN Secret",
      },
      503
    );
  }
  if (requiredAuth) {
    const authHeader = request.headers.get("authorization") || "";
    const provided = authHeader.toLowerCase().startsWith("bearer ")
      ? authHeader.slice(7).trim()
      : "";
    if (!provided || !timingSafeEqual(provided, requiredAuth)) {
      return jsonResponse(
        { ok: false, status: 401, gone: false, reason: "Unauthorized", apns_id: "", error: "Relay 鉴权失败" },
        401
      );
    }
  }

  const contentLen = Number.parseInt(request.headers.get("content-length") || "0", 10);
  if (Number.isFinite(contentLen) && contentLen > MAX_PUSH_BODY_BYTES) {
    return jsonResponse(
      { ok: false, status: 413, gone: false, reason: "PayloadTooLarge", apns_id: "", error: "请求体过大" },
      413
    );
  }

  const globalHardLimit = parsePositiveInt(env.GLOBAL_DAILY_HARD_LIMIT, GLOBAL_DAILY_HARD_LIMIT);
  if (globalCircuitDayKey === todayKey && globalCircuitTripped) {
    return jsonResponse(
      {
        ok: false,
        status: 429,
        gone: false,
        reason: "GlobalDailyQuotaExceeded",
        apns_id: "",
        error: "中继服务今日全局配额熔断已触发，请次日重试或切换直连 APNs",
      },
      429
    );
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse(
      { ok: false, status: 400, gone: false, reason: "InvalidJSON", apns_id: "", error: "无效 JSON 请求体" },
      400
    );
  }

  if (!body || typeof body !== "object") {
    return jsonResponse(
      { ok: false, status: 400, gone: false, reason: "InvalidBody", apns_id: "", error: "请求体必须为 JSON 对象" },
      400
    );
  }

  const deviceToken = String(body.device_token || "").replace(/[\s<>-]+/g, "").toLowerCase();
  if (!TOKEN_RE.test(deviceToken)) {
    return jsonResponse(
      { ok: false, status: 400, gone: true, reason: "BadDeviceToken", apns_id: "", error: "无效的 APNs Device Token" },
      400
    );
  }
  const deviceSalt = String(env.TELEMETRY_DEVICE_SALT || env.TELEMETRY_HASH_SALT || "").trim();
  const deviceHash = await shortSha256Hex(deviceToken, deviceSalt ? `dev:${deviceSalt}` : "");
  const pushType = ALLOWED_PUSH_TYPES.has(body.push_type) ? body.push_type : "alert";

  const allowLiveActivity = ["1", "true", "yes", "on"].includes(
    String(env.ALLOW_LIVE_ACTIVITY || "0").trim().toLowerCase()
  );
  if (pushType === "liveactivity" && !allowLiveActivity) {
    return jsonResponse(
      {
        ok: false,
        status: 403,
        gone: false,
        reason: "LiveActivityDisabled",
        apns_id: "",
        error: "中继已关闭远程 Live Activity 推送，请使用 App 内实时卡片与桌面小组件",
      },
      403
    );
  }

  const nowMs = Date.now();
  const maxPerIp = parsePositiveInt(env.MAX_PER_IP_PER_MIN, 240);
  const maxPerToken = parsePositiveInt(env.MAX_PER_TOKEN_PER_MIN, 60);

  if (!checkRateLimit(ipBuckets, clientIp, maxPerIp, nowMs)) {
    recordTelemetryAsync(env, ctx, {
      ok: false, rate_limited: true, gone: false, push_type: pushType,
      reason: "RelayRateLimited", latency_ms: Date.now() - startMs, device_hash: deviceHash, ip_hash: ipHash,
    });
    return jsonResponse(
      { ok: false, status: 429, gone: false, reason: "RelayRateLimited", apns_id: "", error: "来源 IP 请求过于频繁，请稍后再试" },
      429
    );
  }

  if (!checkRateLimit(tokenBuckets, deviceToken, maxPerToken, nowMs)) {
    recordTelemetryAsync(env, ctx, {
      ok: false, rate_limited: true, gone: false, push_type: pushType,
      reason: "RelayTokenRateLimited", latency_ms: Date.now() - startMs, device_hash: deviceHash, ip_hash: ipHash,
    });
    return jsonResponse(
      { ok: false, status: 429, gone: false, reason: "RelayTokenRateLimited", apns_id: "", error: "目标设备推送频率超限，请稍后再试" },
      429
    );
  }

  // 单设备日配额门禁（免费 20 次/天 vs Pro 1,000 次/天，background 静默角标不扣额度；默认 ENFORCE_DEVICE_QUOTA=0 仅预埋不拦截）
  const enforceQuota = ["1", "true", "yes", "on"].includes(
    String(env.ENFORCE_DEVICE_QUOTA || "").trim().toLowerCase()
  );
  let quotaHitLastFree = false;
  if (enforceQuota) {
    const stub = getStatsStub(env);
    if (stub) {
      const qResp = await stub.fetch("https://stats.internal/quota/check", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ device_hash: deviceHash, push_type: pushType, global_limit: globalHardLimit }),
      });
      if (qResp.ok) {
        const qData = await qResp.json();
        if (!qData.allowed) {
          if (qData.global_exceeded) {
            globalCircuitDayKey = todayKey;
            globalCircuitTripped = true;
            return jsonResponse(
              {
                ok: false,
                status: 429,
                gone: false,
                reason: "GlobalDailyQuotaExceeded",
                apns_id: "",
                error: "中继服务今日全局配额熔断已触发，请次日重试或切换直连 APNs",
              },
              429
            );
          }
          recordTelemetryAsync(env, ctx, {
            ok: false, rate_limited: true, gone: false, push_type: pushType,
            reason: "DailyDeviceQuotaExceeded", latency_ms: Date.now() - startMs, device_hash: deviceHash, ip_hash: ipHash, country,
          });
          return jsonResponse(
            {
              ok: false,
              status: 429,
              gone: false,
              reason: "DailyDeviceQuotaExceeded",
              apns_id: "",
              error: `今日 APNs 推送额度已达上限（${qData.used}/${qData.limit}），消息仍正常保存在收件箱`,
            },
            429
          );
        }
        if (qData.tier === "free" && qData.used === qData.limit) {
          quotaHitLastFree = true;
        }
      }
    }
  }

  const apnsEnv = String(body.apns_env || "production").toLowerCase() === "sandbox" ? "sandbox" : "production";
  const priority = pushType === "background" ? 5 : body.priority === 5 ? 5 : 10;

  let payload = body.payload;
  if (!payload || typeof payload !== "object" || !payload.aps || typeof payload.aps !== "object") {
    return jsonResponse(
      { ok: false, status: 400, gone: false, reason: "InvalidPayload", apns_id: "", error: "payload 缺少有效的 aps 对象" },
      400
    );
  }

  const strictEncryptedOnly = ["1", "true", "yes", "on"].includes(
    String(env.STRICT_ENCRYPTED_ONLY || "0").trim().toLowerCase()
  );
  if (strictEncryptedOnly && pushType === "alert" && !isValidE2EAlertPayload(payload)) {
    return jsonResponse(
      {
        ok: false,
        status: 400,
        gone: false,
        reason: "PlaintextAlertRejected",
        apns_id: "",
        error: "中继已启用纯密文模式 (STRICT_ENCRYPTED_ONLY=1)，拒绝明文 alert 载荷",
      },
      400
    );
  }

  const strictZk = ["1", "true", "yes", "on"].includes(
    String(env.STRICT_ZERO_KNOWLEDGE || "").trim().toLowerCase()
  );
  if (strictZk) {
    payload = redactPayloadZeroKnowledge(payload, pushType);
  }

  // 零知识盲盒占位消息或 HPKE 密文消息禁止篡改 aps.alert.body，避免破坏客户端 NSE 解密/回源。
  const isZeroKnowledgePlaceholder =
    strictZk ||
    isValidE2EAlertPayload(payload) ||
    Boolean(payload?.poster?.hydrate_token) ||
    (String(payload?.aps?.alert?.body || "").trim() === "收到一条新消息" &&
      Number(payload?.aps?.["mutable-content"] || 0) === 1);
  if (
    quotaHitLastFree &&
    !isZeroKnowledgePlaceholder &&
    pushType === "alert" &&
    payload?.aps?.alert &&
    typeof payload.aps.alert === "object"
  ) {
    const note = "\n（今日 20 条免费推送额度已用完，后续消息仍正常保存在收件箱）";
    const candidate = structuredClone(payload);
    candidate.aps.alert.body = String(candidate.aps.alert.body || "") + note;
    if (new TextEncoder().encode(JSON.stringify(candidate)).byteLength <= APNS_MAX_PAYLOAD_BYTES) {
      payload = candidate;
    }
  }

  const payloadBytes = new TextEncoder().encode(JSON.stringify(payload));
  if (payloadBytes.byteLength > APNS_MAX_PAYLOAD_BYTES) {
    return jsonResponse(
      { ok: false, status: 413, gone: false, reason: "PayloadTooLarge", apns_id: "", error: `APNs payload 超过 ${APNS_MAX_PAYLOAD_BYTES} 字节限制` },
      413
    );
  }

  const baseTopic = env.APNS_BUNDLE_ID.trim();
  const topic = pushType === "liveactivity" ? `${baseTopic}.push-type.liveactivity` : baseTopic;
  const host = apnsEnv === "sandbox" ? APNS_SANDBOX_HOST : APNS_PRODUCTION_HOST;
  const url = `${host}/3/device/${deviceToken}`;
  const collapseId = sanitizeCollapseId(body.collapse_id);

  for (let attempt = 0; attempt < 2; attempt++) {
    let jwt;
    try {
      jwt = await getApnsJwt(env, attempt === 1);
    } catch (err) {
      recordTelemetryAsync(env, ctx, {
        ok: false, rate_limited: false, gone: false, push_type: pushType,
        reason: "JWTBuildFailed", latency_ms: Date.now() - startMs, device_hash: deviceHash, ip_hash: ipHash,
      });
      return jsonResponse(
        { ok: false, status: 500, gone: false, reason: "JWTBuildFailed", apns_id: "", error: `APNs JWT 签发失败: ${err?.message || String(err)}` },
        500
      );
    }

    const headers = {
      authorization: `bearer ${jwt}`,
      "apns-topic": topic,
      "apns-push-type": pushType,
      "apns-priority": String(priority),
      "content-type": "application/json",
    };
    if (collapseId) headers["apns-collapse-id"] = collapseId;
    if (body.expiration !== undefined && body.expiration !== null && Number.isFinite(Number(body.expiration))) {
      headers["apns-expiration"] = String(Math.min(2147483647, Math.max(0, Math.trunc(Number(body.expiration)))));
    }

    let resp;
    try {
      resp = await fetch(url, { method: "POST", headers, body: payloadBytes });
    } catch (err) {
      recordTelemetryAsync(env, ctx, {
        ok: false, rate_limited: false, gone: false, push_type: pushType,
        reason: "UpstreamError", latency_ms: Date.now() - startMs, device_hash: deviceHash, ip_hash: ipHash,
      });
      return jsonResponse(
        { ok: false, status: 502, gone: false, reason: "UpstreamError", apns_id: "", error: `APNs 上游连接失败: ${err?.message || String(err)}` },
        502
      );
    }

    const status = resp.status;
    const apnsId = (resp.headers.get("apns-id") || "").trim();
    const elapsed = Date.now() - startMs;
    if (status === 200) {
      recordTelemetryAsync(env, ctx, {
        ok: true, rate_limited: false, gone: false, push_type: pushType, apns_env: apnsEnv,
        reason: "", latency_ms: elapsed, device_hash: deviceHash, ip_hash: ipHash, country,
      });
      return jsonResponse({ ok: true, status: 200, gone: false, reason: "", apns_id: apnsId, error: "" });
    }

    const respText = (await resp.text()).slice(0, 300).trim();
    const reason = parseApnsReason(respText);
    if (status === 403 && reason === "ExpiredProviderToken" && attempt === 0) {
      cachedJwt = "";
      cachedJwtIssuedAt = 0;
      continue;
    }

    const gone = status === 410 || (status === 400 && APNS_GONE_REASONS.has(reason));
    recordTelemetryAsync(env, ctx, {
      ok: false, rate_limited: status === 429, gone, push_type: pushType, apns_env: apnsEnv,
      reason: reason || `HTTP_${status}`, latency_ms: elapsed, device_hash: deviceHash, ip_hash: ipHash, country,
    });
    return jsonResponse(
      { ok: false, status, gone, reason, apns_id: apnsId, error: `APNs HTTP ${status}: ${reason || respText || "APNs error"}` },
      status >= 400 && status < 600 ? status : 502
    );
  }

  return jsonResponse(
    { ok: false, status: 403, gone: false, reason: "ExpiredProviderToken", apns_id: "", error: "APNs HTTP 403: ExpiredProviderToken" },
    403
  );
}

// ---------------------------------------------------------------------------
// Apple StoreKit 2 JWS Verification & Entitlement Binding (/v1/entitlement/bind)
// ---------------------------------------------------------------------------

// Apple Root CA - G3 SHA-256 fingerprint (used by Apple App Store / StoreKit 2 JWS x5c chains)
const APPLE_ROOT_CA_G3_SHA256 = "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179";
const ALLOWED_PRO_PRODUCT_IDS = new Set([
  "me.level6.poster.pro.monthly",
  "me.level6.poster.pro.yearly",
  "me.level6.poster.pro.lifetime",
]);

function b64urlDecodeBytes(str) {
  let b64 = String(str || "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4;
  if (pad) b64 += "=".repeat(4 - pad);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64DecodeBytes(str) {
  const bin = atob(String(str || "").replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Minimal DER TLV reader & X.509 certificate chain verifier (P-256 / P-384)
function readDerElement(bytes, offset) {
  if (offset + 2 > bytes.length) throw new Error("DER EOF");
  const tag = bytes[offset++];
  let len = bytes[offset++];
  if (len & 0x80) {
    const count = len & 0x7f;
    if (count === 0 || count > 4 || offset + count > bytes.length) throw new Error("DER invalid length");
    len = 0;
    for (let i = 0; i < count; i++) len = (len << 8) | bytes[offset++];
  }
  const end = offset + len;
  if (end > bytes.length) throw new Error("DER truncated");
  return { tag, start: offset, end, next: end };
}

function parseDerTimeMs(bytes, el) {
  const text = new TextDecoder().decode(bytes.slice(el.start, el.end)).trim();
  if (el.tag === 0x17) {
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
    if (!m) throw new Error("无效的 X.509 UTCTime");
    const yy = Number(m[1]);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  }
  if (el.tag === 0x18) {
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
    if (!m) throw new Error("无效的 X.509 GeneralizedTime");
    return Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  }
  throw new Error("不支持的 X.509 时间标签");
}

function bytesContainSubarray(haystack, needle) {
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

const OID_P256 = new Uint8Array([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
const OID_P384 = new Uint8Array([0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
const OID_ECDSA_SHA256 = new Uint8Array([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
const OID_ECDSA_SHA384 = new Uint8Array([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]);
// X.509 v3 standard & Apple App Store StoreKit 2 JWS extension OIDs (raw DER OID value hex)
const EXT_OID_BASIC_CONSTRAINTS = "551d13"; // 2.5.29.19
const EXT_OID_KEY_USAGE = "551d0f"; // 2.5.29.15
const EXT_OID_APPLE_STOREKIT_LEAF = "2a864886f76364060b01"; // 1.2.840.113635.100.6.11.1

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function parseX509Extensions(certBytes, start, end) {
  let hasBasicConstraints = false;
  let isCA = false;
  let pathLenConstraint = null;
  let hasKeyUsage = false;
  let hasKeyCertSign = false;
  const extensionOids = new Set();

  let cursor = start;
  while (cursor < end) {
    const field = readDerElement(certBytes, cursor);
    cursor = field.next;
    if (field.tag !== 0xa3) continue; // [3] EXPLICIT Extensions
    const extSeq = readDerElement(certBytes, field.start);
    if (extSeq.tag !== 0x30) throw new Error("Invalid X.509 Extensions SEQUENCE");
    let ep = extSeq.start;
    while (ep < extSeq.end) {
      const ext = readDerElement(certBytes, ep);
      ep = ext.next;
      if (ext.tag !== 0x30) throw new Error("Invalid X.509 Extension item");
      const oidEl = readDerElement(certBytes, ext.start);
      if (oidEl.tag !== 0x06) throw new Error("Missing X.509 Extension OID");
      const oidHex = bytesToHex(certBytes.slice(oidEl.start, oidEl.end));
      extensionOids.add(oidHex);

      let nextEl = readDerElement(certBytes, oidEl.next);
      if (nextEl.tag === 0x01) {
        // Optional critical BOOLEAN
        nextEl = readDerElement(certBytes, nextEl.next);
      }
      if (nextEl.tag !== 0x04) throw new Error("Missing X.509 Extension extnValue");
      const valBytes = certBytes.slice(nextEl.start, nextEl.end);

      if (oidHex === EXT_OID_BASIC_CONSTRAINTS) {
        hasBasicConstraints = true;
        const bcSeq = readDerElement(valBytes, 0);
        if (bcSeq.tag !== 0x30) throw new Error("Invalid BasicConstraints SEQUENCE");
        let bp = bcSeq.start;
        if (bp < bcSeq.end) {
          const first = readDerElement(valBytes, bp);
          if (first.tag === 0x01) {
            isCA = first.end > first.start && valBytes[first.start] !== 0x00;
            bp = first.next;
          }
          if (bp < bcSeq.end) {
            const plEl = readDerElement(valBytes, bp);
            if (plEl.tag === 0x02 && plEl.end > plEl.start && (plEl.end - plEl.start) <= 4) {
              let pl = 0;
              for (let k = plEl.start; k < plEl.end; k++) {
                pl = (pl << 8) | valBytes[k];
              }
              pathLenConstraint = pl;
            }
          }
        }
      } else if (oidHex === EXT_OID_KEY_USAGE) {
        hasKeyUsage = true;
        const kuBit = readDerElement(valBytes, 0);
        if (kuBit.tag !== 0x03 || kuBit.end - kuBit.start < 2) {
          throw new Error("Invalid KeyUsage BIT STRING");
        }
        const unusedBits = valBytes[kuBit.start];
        const firstOctet = valBytes[kuBit.start + 1];
        // RFC 5280 KeyUsage bit 5 (MSB-first, mask 0x04) = keyCertSign
        const totalBits = (kuBit.end - kuBit.start - 1) * 8 - unusedBits;
        hasKeyCertSign = totalBits >= 6 && (firstOctet & 0x04) !== 0;
      }
    }
  }
  return { hasBasicConstraints, isCA, pathLenConstraint, hasKeyUsage, hasKeyCertSign, extensionOids };
}

function parseX509CertParts(certBytes) {
  const cert = readDerElement(certBytes, 0);
  if (cert.tag !== 0x30 || cert.end !== certBytes.length) throw new Error("Not X.509 SEQUENCE");
  const tbs = readDerElement(certBytes, cert.start);
  if (tbs.tag !== 0x30) throw new Error("Not tbsCertificate SEQUENCE");
  const tbsRaw = certBytes.slice(cert.start, tbs.end);

  const sigAlg = readDerElement(certBytes, tbs.next);
  const sigAlgRaw = certBytes.slice(tbs.next, sigAlg.end);
  const sigBitStr = readDerElement(certBytes, sigAlg.next);
  if (sigBitStr.tag !== 0x03 || sigBitStr.start >= sigBitStr.end) throw new Error("Invalid X.509 signatureValue");
  // Skip unused-bits leading byte (0x00)
  const sigDer = certBytes.slice(sigBitStr.start + 1, sigBitStr.end);

  let pos = tbs.start;
  let el = readDerElement(certBytes, pos);
  if (el.tag === 0xa0) {
    pos = el.next;
    el = readDerElement(certBytes, pos);
  }
  let notBeforeMs = 0;
  let notAfterMs = 0;
  for (let i = 0; i < 5; i++) {
    pos = el.next;
    el = readDerElement(certBytes, pos);
    if (i === 2) {
      if (el.tag !== 0x30) throw new Error("Missing X.509 Validity");
      const nb = readDerElement(certBytes, el.start);
      const na = readDerElement(certBytes, nb.next);
      notBeforeMs = parseDerTimeMs(certBytes, nb);
      notAfterMs = parseDerTimeMs(certBytes, na);
    }
  }
  if (el.tag !== 0x30) throw new Error("Missing SubjectPublicKeyInfo");
  const spki = certBytes.slice(pos, el.end);
  const extInfo = parseX509Extensions(certBytes, el.next, tbs.end);
  return { tbsRaw, sigAlgRaw, sigDer, spki, notBeforeMs, notAfterMs, ...extInfo };
}

function derEcdsaSigToP1363(derSig, coordLen) {
  const seq = readDerElement(derSig, 0);
  if (seq.tag !== 0x30) throw new Error("Invalid ECDSA DER signature");
  const rEl = readDerElement(derSig, seq.start);
  const sEl = readDerElement(derSig, rEl.next);
  if (rEl.tag !== 0x02 || sEl.tag !== 0x02) throw new Error("Invalid ECDSA DER r/s");
  const out = new Uint8Array(coordLen * 2);
  const copyInt = (start, end, targetOffset) => {
    let slice = derSig.slice(start, end);
    while (slice.length > 0 && slice[0] === 0x00) slice = slice.slice(1);
    if (slice.length > coordLen) throw new Error("ECDSA integer overflow");
    out.set(slice, targetOffset + (coordLen - slice.length));
  };
  copyInt(rEl.start, rEl.end, 0);
  copyInt(sEl.start, sEl.end, coordLen);
  return out;
}

async function importEcPublicKeyFromSpki(spki) {
  const isP384 = bytesContainSubarray(spki, OID_P384);
  const isP256 = bytesContainSubarray(spki, OID_P256);
  if (!isP256 && !isP384) throw new Error("不支持的证书公钥曲线");
  const namedCurve = isP384 ? "P-384" : "P-256";
  const coordLen = isP384 ? 48 : 32;
  const key = await crypto.subtle.importKey(
    "spki",
    spki.buffer.slice(spki.byteOffset, spki.byteOffset + spki.byteLength),
    { name: "ECDSA", namedCurve },
    false,
    ["verify"]
  );
  return { key, namedCurve, coordLen };
}

async function verifyAppleStoreKitJWS(jwsToken, expectedBundleId, { allowSandbox = false } = {}) {
  const rawToken = String(jwsToken || "").trim();
  if (!rawToken || rawToken.length > MAX_JWS_BYTES) {
    throw new Error("StoreKit JWS 长度非法");
  }
  const parts = rawToken.split(".");
  if (parts.length !== 3) throw new Error("无效的 StoreKit JWS 格式");
  const [hB64, pB64, sB64] = parts;
  const header = JSON.parse(new TextDecoder().decode(b64urlDecodeBytes(hB64)));
  if (header.alg !== "ES256") throw new Error("仅支持 ES256 签名的 Apple JWS");
  if (!Array.isArray(header.x5c) || header.x5c.length < 2 || header.x5c.length > 5) {
    throw new Error("JWS 缺少有效的 Apple x5c 证书链");
  }

  const nowMs = Date.now();
  const certs = header.x5c.map((b64) => {
    const raw = b64DecodeBytes(b64);
    const parsed = parseX509CertParts(raw);
    if (!Number.isFinite(parsed.notBeforeMs) || !Number.isFinite(parsed.notAfterMs)) {
      throw new Error("Apple 证书有效期字段无效");
    }
    if (nowMs < parsed.notBeforeMs || nowMs > parsed.notAfterMs) {
      throw new Error("Apple 证书已过期或尚未生效");
    }
    return { raw, ...parsed };
  });

  // 1) Pin root certificate to official Apple Root CA - G3
  const rootFp = await sha256Hex(certs[certs.length - 1].raw);
  if (rootFp !== APPLE_ROOT_CA_G3_SHA256) {
    throw new Error("JWS 根证书非官方 Apple Root CA - G3");
  }

  // 1.5) Enforce X.509 v3 BasicConstraints, KeyUsage(keyCertSign), pathLenConstraint & Apple StoreKit 2 leaf OID
  const leafCert = certs[0];
  if (leafCert.isCA) {
    throw new Error("StoreKit JWS 叶子证书不可为 CA 证书");
  }
  if (!leafCert.extensionOids.has(EXT_OID_APPLE_STOREKIT_LEAF)) {
    throw new Error("StoreKit JWS 叶子证书缺少 Apple App Store 官方签名扩展 OID");
  }
  for (let i = 1; i < certs.length; i++) {
    const caCert = certs[i];
    if (!caCert.hasBasicConstraints || !caCert.isCA) {
      throw new Error(`Apple 证书链第 ${i} 级缺少合法 CA BasicConstraints 约束`);
    }
    if (caCert.hasKeyUsage && !caCert.hasKeyCertSign) {
      throw new Error(`Apple 证书链第 ${i} 级缺少 keyCertSign 权限`);
    }
    const intermediateBelow = i - 1; // number of non-leaf CA certs below certs[i]
    if (caCert.pathLenConstraint !== null && intermediateBelow > caCert.pathLenConstraint) {
      throw new Error(`Apple 证书链第 ${i} 级超出 pathLenConstraint 限制`);
    }
  }

  // 2) Cryptographically verify every link in the X.509 chain (cert[i] signed by cert[i+1])
  for (let i = 0; i < certs.length - 1; i++) {
    const child = certs[i];
    const issuer = certs[i + 1];
    const { key: issuerKey, coordLen } = await importEcPublicKeyFromSpki(issuer.spki);
    const hashName = bytesContainSubarray(child.sigAlgRaw, OID_ECDSA_SHA384)
      ? "SHA-384"
      : bytesContainSubarray(child.sigAlgRaw, OID_ECDSA_SHA256)
      ? "SHA-256"
      : "";
    if (!hashName) throw new Error("不支持的证书链签名算法");
    const sigP1363 = derEcdsaSigToP1363(child.sigDer, coordLen);
    const linkOk = await crypto.subtle.verify(
      { name: "ECDSA", hash: hashName },
      issuerKey,
      sigP1363,
      child.tbsRaw
    );
    if (!linkOk) throw new Error(`Apple 证书链第 ${i} 级签名校验失败`);
  }

  // 3) Verify JWS payload signature using verified leaf certificate public key
  const { key: leafKey } = await importEcPublicKeyFromSpki(certs[0].spki);
  const sigBytes = b64urlDecodeBytes(sB64);
  const signingInput = new TextEncoder().encode(`${hB64}.${pB64}`);
  const validSig = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    leafKey,
    sigBytes,
    signingInput
  );
  if (!validSig) throw new Error("StoreKit JWS 签名校验失败");

  const payload = JSON.parse(new TextDecoder().decode(b64urlDecodeBytes(pB64)));
  const environment = String(payload.environment || "").trim();
  if (!allowSandbox && environment !== "Production") {
    throw new Error("仅接受正式环境 (Production) App Store 订阅票据");
  }
  if (expectedBundleId && String(payload.bundleId || "") !== expectedBundleId) {
    throw new Error("JWS bundleId 不匹配");
  }
  const productId = String(payload.productId || "");
  if (!ALLOWED_PRO_PRODUCT_IDS.has(productId)) {
    throw new Error("不支持的 Pro 产品 ID");
  }
  const originalTxId = String(payload.originalTransactionId || payload.transactionId || "").trim().slice(0, 64);
  if (!originalTxId) {
    throw new Error("JWS 缺少 originalTransactionId");
  }
  if (payload.revocationDate) {
    throw new Error("该交易已被 Apple 撤销或退款");
  }
  const expiresAtMs = productId === "me.level6.poster.pro.lifetime"
    ? 0
    : Math.max(0, Math.trunc(Number(payload.expiresDate || 0)));
  if (expiresAtMs > 0 && expiresAtMs <= nowMs) {
    throw new Error("订阅已过期");
  }
  return { productId, expiresAtMs, originalTxId, environment };
}

async function handleEntitlementBind(request, env) {
  const clientIp = request.headers.get("cf-connecting-ip") || "unknown";
  const maxBindPerIp = parsePositiveInt(env.MAX_BIND_PER_IP_PER_MIN, MAX_BIND_PER_IP_PER_MIN);
  if (!checkRateLimit(bindIpBuckets, clientIp, maxBindPerIp, Date.now())) {
    return jsonResponse({ ok: false, error: "rate_limited", message: "权益绑定请求过于频繁，请稍后再试" }, 429);
  }
  const contentLen = Number.parseInt(request.headers.get("content-length") || "0", 10);
  if (Number.isFinite(contentLen) && contentLen > MAX_JWS_BYTES + 2048) {
    return jsonResponse({ ok: false, error: "payload_too_large" }, 413);
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "invalid_json" }, 400);
  }
  const deviceToken = String(body?.device_token || "").replace(/[\s<>-]+/g, "").toLowerCase();
  const jws = String(body?.jws_transaction || "").trim();
  if (!TOKEN_RE.test(deviceToken) || !jws) {
    return jsonResponse({ ok: false, error: "missing_token_or_jws" }, 400);
  }

  const expectedBundle = String(env.APNS_BUNDLE_ID || "me.level6.poster.ios").trim();
  const allowSandbox = ["1", "true", "yes", "on"].includes(
    String(env.ALLOW_SANDBOX_ENTITLEMENT || "").trim().toLowerCase()
  );
  let verified;
  try {
    verified = await verifyAppleStoreKitJWS(jws, expectedBundle, { allowSandbox });
  } catch (err) {
    return jsonResponse({ ok: false, error: "invalid_jws", message: err?.message || String(err) }, 403);
  }

  const stub = getStatsStub(env);
  if (!stub) return jsonResponse({ ok: false, error: "stats_unavailable" }, 503);
  const deviceSalt = String(env.TELEMETRY_DEVICE_SALT || env.TELEMETRY_HASH_SALT || "").trim();
  const deviceHash = await shortSha256Hex(deviceToken, deviceSalt ? `dev:${deviceSalt}` : "");
  const maxDevicesPerTx = parsePositiveInt(env.MAX_DEVICES_PER_TX, MAX_DEVICES_PER_TX);
  const res = await stub.fetch("https://stats.internal/entitlement/set", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      device_hash: deviceHash,
      tier: "pro",
      expires_at_ms: verified.expiresAtMs,
      original_tx_id: verified.originalTxId,
      max_devices_per_tx: maxDevicesPerTx,
    }),
  });
  if (res.status === 403) {
    const errBody = await res.json().catch(() => ({ ok: false, error: "tx_device_limit_exceeded" }));
    return jsonResponse(errBody, 403);
  }
  if (!res.ok) return jsonResponse({ ok: false, error: "persist_failed" }, 500);
  return jsonResponse({
    ok: true,
    tier: "pro",
    daily_limit: PRO_DAILY_DEVICE_QUOTA,
    product_id: verified.productId,
    expires_at_ms: verified.expiresAtMs,
  });
}

function checkStatsAuth(request, env) {
  const token = String(env.RELAY_STATS_TOKEN || "").trim();
  if (!token) return false;
  const auth = request.headers.get("authorization") || "";
  const provided = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7).trim() : "";
  return Boolean(provided && timingSafeEqual(provided, token));
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
      const strictZk = ["1", "true", "yes", "on"].includes(
        String(env.STRICT_ZERO_KNOWLEDGE || "").trim().toLowerCase()
      );
      const requireAuth = ["1", "true", "yes", "on"].includes(
        String(env.REQUIRE_RELAY_AUTH || "").trim().toLowerCase()
      );
      const strictEncryptedOnly = ["1", "true", "yes", "on"].includes(
        String(env.STRICT_ENCRYPTED_ONLY || "0").trim().toLowerCase()
      );
      const allowLiveActivity = ["1", "true", "yes", "on"].includes(
        String(env.ALLOW_LIVE_ACTIVITY || "0").trim().toLowerCase()
      );
      const hasCustomSalt = Boolean(String(env.TELEMETRY_HASH_SALT || "").trim());
      return jsonResponse({
        ok: true,
        service: "poster-apns-relay",
        configured: isConfigured(env),
        bundle_id: env.APNS_BUNDLE_ID ? String(env.APNS_BUNDLE_ID).trim() : "",
        auth_required: Boolean(String(env.RELAY_AUTH_TOKEN || "").trim()) || requireAuth,
        auth_enforced: requireAuth,
        strict_zero_knowledge: strictZk,
        strict_encrypted_only: strictEncryptedOnly,
        allow_live_activity: allowLiveActivity,
        telemetry_custom_salt: hasCustomSalt,
        stats_enabled: Boolean(env.RELAY_STATS),
        poster_report_configured: isPosterReportConfigured(env),
      });
    }

    if (request.method === "POST" && url.pathname === "/v1/apns") {
      return handlePush(request, env, ctx);
    }

    if (request.method === "POST" && url.pathname === "/v1/entitlement/bind") {
      return handleEntitlementBind(request, env);
    }

    if (request.method === "GET" && url.pathname === "/stats") {
      if (!checkStatsAuth(request, env)) {
        return jsonResponse({ ok: false, error: "unauthorized" }, 401);
      }
      const summary = await fetchStatsSummary(env);
      if (!summary) return jsonResponse({ ok: false, error: "stats_unavailable" }, 503);
      return jsonResponse({ ok: true, ...summary });
    }

    if (request.method === "POST" && url.pathname === "/admin/push-report") {
      if (!checkStatsAuth(request, env)) {
        return jsonResponse({ ok: false, error: "unauthorized" }, 401);
      }
      const summary = await fetchStatsSummary(env);
      if (!summary) return jsonResponse({ ok: false, error: "stats_unavailable" }, 503);
      const mode = url.searchParams.get("type") || "live";
      if (mode === "daily") {
        const res = await pushDailyDigest(env, summary);
        return jsonResponse({ ok: res.ok, type: "daily", poster: res });
      }
      const res = await pushLiveMonitorCard(env, summary);
      return jsonResponse({ ok: res.ok, type: "live", poster: res });
    }

    return jsonResponse({ ok: false, error: "not_found" }, 404);
  },

  async scheduled(controller, env, ctx) {
    const task = (async () => {
      const summary = await fetchStatsSummary(env);
      if (!summary) return;
      if (controller.cron === "0 13 * * *") {
        await pushDailyDigest(env, summary);
      } else {
        await pushLiveMonitorCard(env, summary);
        await checkAndPushAlerts(env, summary);
      }
    })();
    ctx.waitUntil(task);
  },
};
