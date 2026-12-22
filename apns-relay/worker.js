/**
 * Poster APNs Relay — Stateless Cloudflare Worker
 *
 * Bridges self-hosted Poster servers to Apple Push Notification service (APNs)
 * without exposing the developer's .p8 private key.
 *
 * Required Secrets (via `wrangler secret put` or Cloudflare API):
 *   - APNS_TEAM_ID        : 10-character Apple Developer Team ID
 *   - APNS_KEY_ID         : 10-character APNs Auth Key ID
 *   - APNS_BUNDLE_ID      : Target iOS App Bundle ID (e.g. me.level6.poster.ios)
 *   - APNS_PRIVATE_KEY    : Contents of AuthKey_XXXXXX.p8 (PKCS#8 PEM)
 *
 * Optional Secrets / Vars:
 *   - RELAY_AUTH_TOKEN       : Optional Bearer token required on POST /v1/apns
 *   - STRICT_ZERO_KNOWLEDGE  : "1" to strip plaintext alert body/media on relay
 *   - MAX_PER_TOKEN_PER_MIN  : Per-device-token rate limit (default 60)
 *   - MAX_PER_IP_PER_MIN     : Per-source-IP rate limit (default 240)
 */

const APNS_PRODUCTION_HOST = "https://api.push.apple.com";
const APNS_SANDBOX_HOST = "https://api.sandbox.push.apple.com";
const APNS_MAX_PAYLOAD_BYTES = 4096;
const APNS_JWT_REFRESH_MS = 45 * 60 * 1000; // 45 minutes (Apple allows up to 60 min)
const TOKEN_RE = /^[0-9a-fA-F]{32,256}$/;
const ALLOWED_PUSH_TYPES = new Set(["alert", "background", "liveactivity"]);
const APNS_GONE_REASONS = new Set([
  "Unregistered",
  "BadDeviceToken",
  "DeviceTokenNotForTopic",
  "TopicDisallowed",
]);

// Isolate-scoped caches (reset automatically when Worker cold-starts)
let cachedKeyFingerprint = "";
let cachedCryptoKey = null;
let cachedJwt = "";
let cachedJwtIssuedAt = 0;

// Sliding-window rate limit buckets (key -> timestamps[] within last 60s)
const tokenBuckets = new Map();
const ipBuckets = new Map();
let lastBucketPrune = 0;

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

function parsePositiveInt(raw, fallback) {
  const n = Number.parseInt(String(raw ?? ""), 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function checkRateLimit(map, key, limit, nowMs) {
  const windowStart = nowMs - 60_000;
  if (nowMs - lastBucketPrune > 30_000) {
    lastBucketPrune = nowMs;
    for (const [k, list] of map.entries()) {
      const recent = list.filter((ts) => ts > windowStart);
      if (recent.length === 0) map.delete(k);
      else map.set(k, recent);
    }
  }
  const existing = (map.get(key) || []).filter((ts) => ts > windowStart);
  if (existing.length >= limit) {
    map.set(key, existing);
    return false;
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
  // Web Crypto ECDSA produces raw IEEE P1363 (r || s, 64 bytes for P-256), matching RFC 7515 ES256.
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

function sanitizeCollapseId(raw) {
  return String(raw || "")
    .replace(/[\r\n\x00-\x1f\x7f]+/g, "")
    .trim()
    .slice(0, 64);
}

function redactPayloadZeroKnowledge(payload, pushType) {
  if (pushType !== "alert" || !payload || typeof payload !== "object") {
    return payload;
  }
  const aps = payload.aps && typeof payload.aps === "object" ? payload.aps : {};
  const nextAps = {
    alert: { title: "Poster", body: "收到一条新消息" },
    "mutable-content": 1,
  };
  if (typeof aps.badge === "number") nextAps.badge = aps.badge;
  if (aps.sound !== undefined) nextAps.sound = aps.sound;
  if (typeof aps["thread-id"] === "string") nextAps["thread-id"] = aps["thread-id"];
  if (typeof aps["interruption-level"] === "string") {
    nextAps["interruption-level"] = aps["interruption-level"];
  }
  if (typeof aps["relevance-score"] === "number") {
    nextAps["relevance-score"] = aps["relevance-score"];
  }

  const out = { aps: nextAps };
  if (payload.poster && typeof payload.poster === "object") {
    const p = payload.poster;
    const minimalPoster = {};
    for (const k of ["v", "id", "kind", "card_key", "channel", "level", "privacy", "tag", "delete", "sync_badge"]) {
      if (p[k] !== undefined) minimalPoster[k] = p[k];
    }
    out.poster = minimalPoster;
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

async function handlePush(request, env) {
  if (!isConfigured(env)) {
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

  const requiredAuth = String(env.RELAY_AUTH_TOKEN || "").trim();
  if (requiredAuth) {
    const authHeader = request.headers.get("authorization") || "";
    const provided = authHeader.toLowerCase().startsWith("bearer ")
      ? authHeader.slice(7).trim()
      : "";
    if (!provided || !timingSafeEqual(provided, requiredAuth)) {
      return jsonResponse(
        {
          ok: false,
          status: 401,
          gone: false,
          reason: "Unauthorized",
          apns_id: "",
          error: "Relay 鉴权失败",
        },
        401
      );
    }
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
      {
        ok: false,
        status: 400,
        gone: true,
        reason: "BadDeviceToken",
        apns_id: "",
        error: "无效的 APNs Device Token",
      },
      400
    );
  }

  const nowMs = Date.now();
  const maxPerIp = parsePositiveInt(env.MAX_PER_IP_PER_MIN, 240);
  const maxPerToken = parsePositiveInt(env.MAX_PER_TOKEN_PER_MIN, 60);
  const clientIp = request.headers.get("cf-connecting-ip") || "unknown";

  if (!checkRateLimit(ipBuckets, clientIp, maxPerIp, nowMs)) {
    return jsonResponse(
      {
        ok: false,
        status: 429,
        gone: false,
        reason: "RelayRateLimited",
        apns_id: "",
        error: "来源 IP 请求过于频繁，请稍后再试",
      },
      429
    );
  }

  if (!checkRateLimit(tokenBuckets, deviceToken, maxPerToken, nowMs)) {
    return jsonResponse(
      {
        ok: false,
        status: 429,
        gone: false,
        reason: "RelayTokenRateLimited",
        apns_id: "",
        error: "目标设备推送频率超限，请稍后再试",
      },
      429
    );
  }

  const pushType = ALLOWED_PUSH_TYPES.has(body.push_type) ? body.push_type : "alert";
  const apnsEnv = String(body.apns_env || "production").toLowerCase() === "sandbox" ? "sandbox" : "production";
  const priority = pushType === "background" ? 5 : body.priority === 5 ? 5 : 10;

  let payload = body.payload;
  if (!payload || typeof payload !== "object" || !payload.aps || typeof payload.aps !== "object") {
    return jsonResponse(
      {
        ok: false,
        status: 400,
        gone: false,
        reason: "InvalidPayload",
        apns_id: "",
        error: "payload 缺少有效的 aps 对象",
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

  const payloadBytes = new TextEncoder().encode(JSON.stringify(payload));
  if (payloadBytes.byteLength > APNS_MAX_PAYLOAD_BYTES) {
    return jsonResponse(
      {
        ok: false,
        status: 413,
        gone: false,
        reason: "PayloadTooLarge",
        apns_id: "",
        error: `APNs payload 超过 ${APNS_MAX_PAYLOAD_BYTES} 字节限制`,
      },
      413
    );
  }

  // Always lock topic to the operator's own bundle ID to prevent abuse.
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
      return jsonResponse(
        {
          ok: false,
          status: 500,
          gone: false,
          reason: "JWTBuildFailed",
          apns_id: "",
          error: `APNs JWT 签发失败: ${err?.message || String(err)}`,
        },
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
      headers["apns-expiration"] = String(Math.max(0, Math.trunc(Number(body.expiration))));
    }

    let resp;
    try {
      resp = await fetch(url, {
        method: "POST",
        headers,
        body: payloadBytes,
      });
    } catch (err) {
      return jsonResponse(
        {
          ok: false,
          status: 502,
          gone: false,
          reason: "UpstreamError",
          apns_id: "",
          error: `APNs 上游连接失败: ${err?.message || String(err)}`,
        },
        502
      );
    }

    const status = resp.status;
    const apnsId = (resp.headers.get("apns-id") || "").trim();
    if (status === 200) {
      return jsonResponse({
        ok: true,
        status: 200,
        gone: false,
        reason: "",
        apns_id: apnsId,
        error: "",
      });
    }

    const respText = (await resp.text()).slice(0, 300).trim();
    const reason = parseApnsReason(respText);
    if (status === 403 && reason === "ExpiredProviderToken" && attempt === 0) {
      cachedJwt = "";
      cachedJwtIssuedAt = 0;
      continue;
    }

    const gone = status === 410 || (status === 400 && APNS_GONE_REASONS.has(reason));
    return jsonResponse(
      {
        ok: false,
        status,
        gone,
        reason,
        apns_id: apnsId,
        error: `APNs HTTP ${status}: ${reason || respText || "APNs error"}`,
      },
      status >= 400 && status < 600 ? status : 502
    );
  }

  return jsonResponse(
    {
      ok: false,
      status: 403,
      gone: false,
      reason: "ExpiredProviderToken",
      apns_id: "",
      error: "APNs HTTP 403: ExpiredProviderToken",
    },
    403
  );
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
      const strictZk = ["1", "true", "yes", "on"].includes(
        String(env.STRICT_ZERO_KNOWLEDGE || "").trim().toLowerCase()
      );
      return jsonResponse({
        ok: true,
        service: "poster-apns-relay",
        configured: isConfigured(env),
        bundle_id: env.APNS_BUNDLE_ID ? String(env.APNS_BUNDLE_ID).trim() : "",
        auth_required: Boolean(String(env.RELAY_AUTH_TOKEN || "").trim()),
        strict_zero_knowledge: strictZk,
      });
    }

    if (request.method === "POST" && url.pathname === "/v1/apns") {
      return handlePush(request, env);
    }

    return jsonResponse({ ok: false, error: "not_found" }, 404);
  },
};
