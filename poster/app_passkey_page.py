"""Standalone HTML bridge page for universal ASWebAuthenticationSession Passkey login/registration."""
from __future__ import annotations

import json
from typing import Any

APP_PASSKEY_REDIRECT_URI = "poster://auth/callback"


def render_app_passkey_page(
    *,
    mode: str,
    state: str,
    code_challenge: str,
    rp_name: str = "Poster",
    username: str = "",
    invite_code: str = "",
    bind_ticket: str = "",
    device_name: str = "",
    device_id: str = "",
) -> str:
    clean_mode = mode if mode in {"login", "register", "add"} else "login"
    cfg: dict[str, Any] = {
        "mode": clean_mode,
        "state": state,
        "codeChallenge": code_challenge,
        "redirectUri": APP_PASSKEY_REDIRECT_URI,
        "username": username,
        "inviteCode": invite_code,
        "bindTicket": bind_ticket,
        "deviceName": device_name,
        "deviceId": device_id,
    }
    cfg_json = json.dumps(cfg, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    safe_rp = (rp_name or "Poster").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    if clean_mode == "register":
        title_zh = "使用通行密钥创建账号"
        btn_zh = "创建通行密钥并登录"
        desc_zh = "将通过当前域名的 WebAuthn 通行密钥完成注册，完成后自动返回 Poster 应用。"
    elif clean_mode == "add":
        title_zh = "绑定新的通行密钥"
        btn_zh = "添加通行密钥"
        desc_zh = "将为当前账号新增一把通行密钥并同步至钥匙串，完成后自动返回 Poster 应用。"
    else:
        title_zh = "使用通行密钥登录"
        btn_zh = "使用面容 ID / 触控 ID 登录"
        desc_zh = "将验证当前域名的通行密钥，验证成功后自动返回 Poster 应用。"

    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>{safe_rp} · {title_zh}</title>
<style>
  :root {{
    color-scheme: light dark;
    --bg: #f5f5f7;
    --card: #ffffff;
    --fg: #1d1d1f;
    --muted: #6e6e73;
    --accent: #007aff;
    --accent-fg: #ffffff;
    --danger: #ff3b30;
    --border: rgba(60, 60, 67, 0.12);
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg: #000000;
      --card: #1c1c1e;
      --fg: #f5f5f7;
      --muted: #98989d;
      --accent: #0a84ff;
      --accent-fg: #ffffff;
      --danger: #ff453a;
      --border: rgba(255, 255, 255, 0.14);
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
    background: var(--bg);
    color: var(--fg);
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", sans-serif;
  }}
  .card {{
    width: 100%;
    max-width: 400px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 22px;
    padding: 28px 24px;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.08);
    text-align: center;
  }}
  .badge {{
    display: inline-block;
    padding: 4px 12px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    color: var(--accent);
    background: color-mix(in srgb, var(--accent) 12%, transparent);
    margin-bottom: 12px;
  }}
  h1 {{ margin: 0 0 8px; font-size: 22px; line-height: 1.3; }}
  p {{ margin: 0 0 22px; font-size: 14px; line-height: 1.55; color: var(--muted); }}
  .host {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; color: var(--fg); margin-bottom: 18px; word-break: break-all; }}
  button {{
    width: 100%;
    border: 0;
    border-radius: 14px;
    padding: 14px 18px;
    font-size: 16px;
    font-weight: 600;
    background: var(--accent);
    color: var(--accent-fg);
    cursor: pointer;
  }}
  button:disabled {{ opacity: 0.6; cursor: default; }}
  .status {{ margin-top: 16px; font-size: 13px; color: var(--muted); min-height: 20px; word-break: break-word; }}
  .status.err {{ color: var(--danger); }}
</style>
</head>
<body>
<main class="card">
  <div class="badge">{safe_rp} Passkey</div>
  <h1>{title_zh}</h1>
  <div class="host" id="hostLabel"></div>
  <p>{desc_zh}</p>
  <button id="goBtn" type="button">{btn_zh}</button>
  <div class="status" id="status"></div>
</main>
<script>
(() => {{
  const CFG = {cfg_json};
  const hostEl = document.getElementById("hostLabel");
  const btn = document.getElementById("goBtn");
  const statusEl = document.getElementById("status");
  hostEl.textContent = window.location.origin;

  function setStatus(msg, isErr) {{
    statusEl.textContent = msg || "";
    statusEl.className = isErr ? "status err" : "status";
  }}

  function b64uToBytes(str) {{
    const norm = String(str || "").replace(/-/g, "+").replace(/_/g, "/");
    const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
    const bin = atob(norm + pad);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }}

  function bytesToB64u(buf) {{
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
  }}

  async function postJson(url, body) {{
    const res = await fetch(url, {{
      method: "POST",
      headers: {{ "Content-Type": "application/json" }},
      credentials: "same-origin",
      body: JSON.stringify(body),
    }});
    const data = await res.json().catch(() => ({{}}));
    if (!res.ok) {{
      throw new Error(data.message || data.error || ("HTTP " + res.status));
    }}
    return data;
  }}

  let running = false;
  async function runFlow() {{
    if (running) return;
    if (!window.PublicKeyCredential || !navigator.credentials) {{
      setStatus("当前浏览器不支持通行密钥（WebAuthn）。", true);
      return;
    }}
    running = true;
    btn.disabled = true;
    setStatus("正在唤起系统通行密钥验证…", false);
    try {{
      let verifyResp = null;
      if (CFG.mode === "login") {{
        const opts = await postJson("/api/app/auth/passkey/login/options", {{
          username: CFG.username || "",
        }});
        const pk = opts.publicKey || {{}};
        const pubKeyReq = {{
          challenge: b64uToBytes(pk.challenge),
          rpId: pk.rpId,
          timeout: pk.timeout || 60000,
          userVerification: pk.userVerification || "required",
        }};
        if (Array.isArray(pk.allowCredentials) && pk.allowCredentials.length > 0) {{
          pubKeyReq.allowCredentials = pk.allowCredentials.map((c) => ({{
            type: c.type || "public-key",
            id: b64uToBytes(c.id),
            transports: c.transports,
          }}));
        }}
        const cred = await navigator.credentials.get({{ publicKey: pubKeyReq }});
        if (!cred) throw new Error("未返回通行密钥断言");
        verifyResp = await postJson("/api/app/auth/passkey/login/verify", {{
          challenge_id: opts.challenge_id,
          device_name: CFG.deviceName || "iPhone",
          device_id: CFG.deviceId || "",
          app_code_challenge: CFG.codeChallenge,
          app_redirect_uri: CFG.redirectUri,
          credential: {{
            id: cred.id,
            rawId: bytesToB64u(cred.rawId),
            type: cred.type,
            response: {{
              clientDataJSON: bytesToB64u(cred.response.clientDataJSON),
              authenticatorData: bytesToB64u(cred.response.authenticatorData),
              signature: bytesToB64u(cred.response.signature),
              userHandle: cred.response.userHandle ? bytesToB64u(cred.response.userHandle) : "",
            }},
          }},
        }});
      }} else {{
        const optPayload = CFG.mode === "add"
          ? {{ bind_ticket: CFG.bindTicket || "", flow: "add" }}
          : {{
              username: CFG.username || "",
              display_name: CFG.username || "",
              invite_code: CFG.inviteCode || "",
              flow: "signup",
            }};
        const opts = await postJson("/api/app/auth/passkey/register/options", optPayload);
        const pk = opts.publicKey || {{}};
        const pubKeyCreate = {{
          challenge: b64uToBytes(pk.challenge),
          rp: pk.rp,
          user: {{
            id: b64uToBytes(pk.user.id),
            name: pk.user.name,
            displayName: pk.user.displayName || pk.user.name,
          }},
          pubKeyCredParams: pk.pubKeyCredParams || [
            {{ type: "public-key", alg: -7 }},
            {{ type: "public-key", alg: -257 }},
          ],
          timeout: pk.timeout || 60000,
          attestation: pk.attestation || "none",
          authenticatorSelection: pk.authenticatorSelection || {{
            residentKey: "required",
            requireResidentKey: true,
            userVerification: "required",
          }},
        }};
        if (Array.isArray(pk.excludeCredentials) && pk.excludeCredentials.length > 0) {{
          pubKeyCreate.excludeCredentials = pk.excludeCredentials.map((c) => ({{
            type: c.type || "public-key",
            id: b64uToBytes(c.id),
            transports: c.transports,
          }}));
        }}
        const cred = await navigator.credentials.create({{ publicKey: pubKeyCreate }});
        if (!cred) throw new Error("未返回通行密钥注册凭证");
        verifyResp = await postJson("/api/app/auth/passkey/register/verify", {{
          challenge_id: opts.challenge_id,
          name: CFG.deviceName ? (CFG.deviceName + " 通行密钥") : "Apple 通行密钥",
          device_name: CFG.deviceName || "iPhone",
          device_id: CFG.deviceId || "",
          app_code_challenge: CFG.codeChallenge,
          app_redirect_uri: CFG.redirectUri,
          credential: {{
            id: cred.id,
            rawId: bytesToB64u(cred.rawId),
            type: cred.type,
            response: {{
              clientDataJSON: bytesToB64u(cred.response.clientDataJSON),
              attestationObject: bytesToB64u(cred.response.attestationObject),
              transports: typeof cred.response.getTransports === "function" ? cred.response.getTransports() : ["internal"],
            }},
          }},
        }});
      }}
      const code = verifyResp && verifyResp.app_auth_code;
      if (!code) {{
        throw new Error("服务端未返回一次性授权码，请确认服务端版本 >= v1.5.0");
      }}
      setStatus("验证成功，正在返回 Poster 应用…", false);
      const target = CFG.redirectUri
        + "?code=" + encodeURIComponent(code)
        + "&state=" + encodeURIComponent(CFG.state || "");
      window.location.replace(target);
    }} catch (err) {{
      const msg = (err && err.name === "NotAllowedError")
        ? "已取消或需要点击下方按钮继续验证"
        : ((err && err.message) || String(err || "认证失败"));
      setStatus(msg, true);
      btn.disabled = false;
      running = false;
    }}
  }}

  btn.addEventListener("click", runFlow);
  if (CFG.mode === "login") {{
    setTimeout(() => {{ runFlow(); }}, 150);
  }}
}})();
</script>
</body>
</html>
"""
