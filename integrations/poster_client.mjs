/**
 * Poster 轻量级 Node.js / ESM 推送客户端（poster.push.v1）。
 *
 * 单文件、零第三方依赖（仅使用 Node.js 18+ 内置 fetch 与 node:crypto），
 * 可直接拷贝到任意 Node.js / TypeScript 项目中使用。
 */
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";

const RETRYABLE_STATUS = new Set([408, 425, 429, 500, 502, 503, 504]);

export class PosterPushError extends Error {
  constructor(message, { status = null, retryable = false } = {}) {
    super(message);
    this.name = "PosterPushError";
    this.status = status;
    this.retryable = retryable;
  }
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

function detectImageContentType(buf, filename = "") {
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
    return "image/png";
  }
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return "image/jpeg";
  }
  if (buf.length >= 6 && (buf.subarray(0, 6).toString("ascii") === "GIF87a" || buf.subarray(0, 6).toString("ascii") === "GIF89a")) {
    return "image/gif";
  }
  if (buf.length >= 12 && buf.subarray(0, 4).toString("ascii") === "RIFF" && buf.subarray(8, 12).toString("ascii") === "WEBP") {
    return "image/webp";
  }
  const ext = path.extname(filename).toLowerCase();
  if (ext === ".png") return "image/png";
  if (ext === ".jpg" || ext === ".jpeg") return "image/jpeg";
  if (ext === ".gif") return "image/gif";
  if (ext === ".webp") return "image/webp";
  return "application/octet-stream";
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class PosterClient {
  constructor(
    baseUrl,
    pushKey,
    {
      source = "poster-client",
      timeoutMs = 10000,
      maxRetries = 3,
      backoffBaseMs = 500,
      backoffMaxMs = 8000,
    } = {},
  ) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, "");
    this.pushKey = String(pushKey).trim();
    this.source = String(source || "poster-client").trim() || "poster-client";
    this.timeoutMs = timeoutMs;
    this.maxRetries = Math.max(0, Number(maxRetries) || 0);
    this.backoffBaseMs = Math.max(0, Number(backoffBaseMs) || 0);
    this.backoffMaxMs = Math.max(this.backoffBaseMs, Number(backoffMaxMs) || 0);
  }

  _stableCardKey(payload) {
    const hash = crypto
      .createHash("sha256")
      .update(`${this.source}\n${canonicalJson(payload)}`)
      .digest("hex");
    return `auto-${hash.slice(0, 32)}`;
  }

  _cardKeyFor(reqPath, payload) {
    if (payload && typeof payload === "object") {
      for (const k of ["card_key", "collapse_key", "collapseKey", "id"]) {
        if (payload[k]) return String(payload[k]);
      }
    }
    const match = reqPath.match(/\/api\/v1\/cards\/([^/?]+)/);
    return match ? decodeURIComponent(match[1]) : "";
  }

  _retryDelayMs(attempt, retryAfter) {
    let delay = Math.min(this.backoffMaxMs, this.backoffBaseMs * 2 ** attempt);
    delay *= 0.5 + Math.random() * 0.5;
    if (retryAfter) {
      const sec = Number(retryAfter);
      if (Number.isFinite(sec) && sec > 0) {
        delay = Math.max(delay, Math.min(sec * 1000, this.backoffMaxMs * 2));
      }
    }
    return delay;
  }

  async _sendRaw(method, reqPath, { body = undefined, contentType = "application/json; charset=utf-8", idempotencyKey = "" } = {}) {
    const url = `${this.baseUrl}${reqPath}`;
    const attempts = this.maxRetries + 1;
    let lastError = null;

    for (let attempt = 0; attempt < attempts; attempt += 1) {
      const headers = {
        Authorization: `Bearer ${this.pushKey}`,
        "User-Agent": "PosterClient/1.1",
      };
      if (body !== undefined && contentType) headers["Content-Type"] = contentType;
      if (idempotencyKey) headers["Idempotency-Key"] = idempotencyKey;

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const resp = await fetch(url, { method, headers, body, signal: controller.signal });
        const text = await resp.text();
        if (!resp.ok) {
          const retryable = RETRYABLE_STATUS.has(resp.status);
          lastError = new PosterPushError(`HTTP ${resp.status}: ${text.slice(0, 300)}`, {
            status: resp.status,
            retryable,
          });
          if (!retryable || attempt === attempts - 1) throw lastError;
          await sleep(this._retryDelayMs(attempt, resp.headers.get("retry-after")));
          continue;
        }
        return text ? JSON.parse(text) : { ok: true };
      } catch (err) {
        if (err instanceof PosterPushError) throw err;
        lastError = new PosterPushError(`网络错误: ${err?.message || err}`, { retryable: true });
        if (attempt === attempts - 1) throw lastError;
        await sleep(this._retryDelayMs(attempt));
      } finally {
        clearTimeout(timer);
      }
    }
    throw lastError || new PosterPushError("请求失败");
  }

  async _request(method, reqPath, payload = null) {
    const body = payload === null ? undefined : JSON.stringify(payload);
    const cardKey = this._cardKeyFor(reqPath, payload);
    const idempotencyKey = cardKey ? `${this.source}:${cardKey}` : "";
    return this._sendRaw(method, reqPath, { body, idempotencyKey });
  }

  async push(payload) {
    const body = { ...payload };
    const hasKey = ["card_key", "id", "collapse_key", "collapseKey"].some((k) => String(body[k] || "").trim());
    if (!hasKey) body.card_key = this._stableCardKey(body);
    if (!body.source) body.source = this.source;
    return this._request("POST", "/api/v1/push", body);
  }

  async pushText(title, body = "", { channel = "", subtitle = "", url = "", level = "active", tone = "", tags = null, card_key = "", ...extra } = {}) {
    const payload = { title, level, ...extra };
    if (body) payload.body = body;
    if (channel) payload.channel = channel;
    if (subtitle) payload.subtitle = subtitle;
    if (url) payload.url = url;
    if (tone) payload.tone = tone;
    if (tags?.length) payload.tags = [...tags];
    if (card_key) payload.card_key = card_key;
    return this.push(payload);
  }

  async upsertLiveCard(cardKey, payload) {
    const body = { notify: false, source: this.source, ...payload };
    return this._request("PUT", `/api/v1/cards/${encodeURIComponent(cardKey)}`, body);
  }

  async patchLiveCard(cardKey, patch = {}) {
    const body = { notify: false, level: "active", source: this.source, ...patch };
    return this._request("PATCH", `/api/v1/cards/${encodeURIComponent(cardKey)}`, body);
  }

  async deleteCard(cardKey) {
    return this._request("DELETE", `/api/v1/cards/${encodeURIComponent(cardKey)}`);
  }

  async deleteMessage(messageIdOrCardKey) {
    return this._request("DELETE", `/api/v1/messages/${encodeURIComponent(String(messageIdOrCardKey))}`);
  }

  async uploadMedia(dataOrPath, { contentType = "" } = {}) {
    let raw;
    let filename = "";
    if (typeof dataOrPath === "string") {
      filename = path.basename(dataOrPath);
      raw = await fs.readFile(dataOrPath);
    } else {
      raw = Buffer.from(dataOrPath);
    }
    const mime = contentType || detectImageContentType(raw, filename);
    return this._sendRaw("POST", "/api/v1/media", { body: raw, contentType: mime });
  }
}
