"""Pure-Python WebAuthn / Passkey verification (ES256 & RS256 via cryptography) + minimal HTTPS auth page."""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import struct
from typing import Any
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


# ---------------------------------------------------------------------------
# Base64URL helpers
# ---------------------------------------------------------------------------

def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    raw = str(text or "").strip()
    if not raw:
        return b""
    pad = (-len(raw)) % 4
    return base64.urlsafe_b64decode(raw + ("=" * pad))


# ---------------------------------------------------------------------------
# Minimal RFC 8949 CBOR decoder (covers WebAuthn attestationObject & COSE keys)
# ---------------------------------------------------------------------------

class CBORDecodeError(ValueError):
    """Raised when CBOR binary payload is malformed."""


_CBOR_MAX_DEPTH = 16
_CBOR_MAX_ITEMS = 256
_CBOR_MAX_BYTES = 65536


def _cbor_read_uint(data: bytes, pos: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, pos
    if ai == 24:
        if pos + 1 > len(data):
            raise CBORDecodeError("truncated 1-byte uint")
        return data[pos], pos + 1
    if ai == 25:
        if pos + 2 > len(data):
            raise CBORDecodeError("truncated 2-byte uint")
        return struct.unpack("!H", data[pos : pos + 2])[0], pos + 2
    if ai == 26:
        if pos + 4 > len(data):
            raise CBORDecodeError("truncated 4-byte uint")
        return struct.unpack("!I", data[pos : pos + 4])[0], pos + 4
    if ai == 27:
        if pos + 8 > len(data):
            raise CBORDecodeError("truncated 8-byte uint")
        return struct.unpack("!Q", data[pos : pos + 8])[0], pos + 8
    raise CBORDecodeError(f"unsupported CBOR additional info: {ai}")


def cbor_decode_one(data: bytes, pos: int = 0, _depth: int = 0) -> tuple[Any, int]:
    if _depth > _CBOR_MAX_DEPTH:
        raise CBORDecodeError("CBOR nesting depth limit exceeded")
    if pos >= len(data):
        raise CBORDecodeError("unexpected EOF in CBOR")
    initial = data[pos]
    pos += 1
    major = initial >> 5
    ai = initial & 0x1F

    if major == 0:  # unsigned integer
        return _cbor_read_uint(data, pos, ai)
    if major == 1:  # negative integer
        val, pos = _cbor_read_uint(data, pos, ai)
        return -1 - val, pos
    if major == 2:  # byte string
        length, pos = _cbor_read_uint(data, pos, ai)
        if length > _CBOR_MAX_BYTES or length > len(data) - pos:
            raise CBORDecodeError("truncated or oversized byte string")
        end = pos + length
        return data[pos:end], end
    if major == 3:  # text string
        length, pos = _cbor_read_uint(data, pos, ai)
        if length > _CBOR_MAX_BYTES or length > len(data) - pos:
            raise CBORDecodeError("truncated or oversized text string")
        end = pos + length
        return data[pos:end].decode("utf-8"), end
    if major == 4:  # array
        length, pos = _cbor_read_uint(data, pos, ai)
        if length > _CBOR_MAX_ITEMS or length > len(data) - pos:
            raise CBORDecodeError("CBOR array length exceeds limit")
        items = []
        for _ in range(length):
            val, pos = cbor_decode_one(data, pos, _depth + 1)
            items.append(val)
        return items, pos
    if major == 5:  # map
        length, pos = _cbor_read_uint(data, pos, ai)
        if length > _CBOR_MAX_ITEMS or length * 2 > len(data) - pos:
            raise CBORDecodeError("CBOR map length exceeds limit")
        mapping: dict[Any, Any] = {}
        for _ in range(length):
            k, pos = cbor_decode_one(data, pos, _depth + 1)
            v, pos = cbor_decode_one(data, pos, _depth + 1)
            mapping[k] = v
        return mapping, pos
    if major == 6:  # semantic tag -> unwrap value
        _, pos = _cbor_read_uint(data, pos, ai)
        return cbor_decode_one(data, pos, _depth + 1)
    if major == 7:  # simple / float
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai in (22, 23):
            return None, pos
        if ai == 24:
            if pos + 1 > len(data):
                raise CBORDecodeError("truncated simple value")
            return data[pos], pos + 1
        if ai == 25:
            if pos + 2 > len(data):
                raise CBORDecodeError("truncated float16")
            return struct.unpack("!e", data[pos : pos + 2])[0], pos + 2
        if ai == 26:
            if pos + 4 > len(data):
                raise CBORDecodeError("truncated float32")
            return struct.unpack("!f", data[pos : pos + 4])[0], pos + 4
        if ai == 27:
            if pos + 8 > len(data):
                raise CBORDecodeError("truncated float64")
            return struct.unpack("!d", data[pos : pos + 8])[0], pos + 8
    raise CBORDecodeError(f"unsupported CBOR major={major} ai={ai}")


def cbor_decode(data: bytes) -> Any:
    if len(data) > _CBOR_MAX_BYTES:
        raise CBORDecodeError("CBOR payload exceeds maximum size")
    val, _ = cbor_decode_one(data, 0, 0)
    return val


def cbor_encode(obj: Any) -> bytes:
    """Minimal CBOR encoder (for tests and canonical COSE serialization)."""
    def _head(major: int, n: int) -> bytes:
        prefix = major << 5
        if n < 24:
            return bytes([prefix | n])
        if n < 0x100:
            return bytes([prefix | 24, n])
        if n < 0x10000:
            return bytes([prefix | 25]) + struct.pack("!H", n)
        if n < 0x100000000:
            return bytes([prefix | 26]) + struct.pack("!I", n)
        return bytes([prefix | 27]) + struct.pack("!Q", n)

    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if obj is None:
        return b"\xf6"
    if isinstance(obj, int):
        if obj >= 0:
            return _head(0, obj)
        return _head(1, -1 - obj)
    if isinstance(obj, (bytes, bytearray)):
        raw = bytes(obj)
        return _head(2, len(raw)) + raw
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(obj, (list, tuple)):
        return _head(4, len(obj)) + b"".join(cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        return _head(5, len(obj)) + b"".join(
            cbor_encode(k) + cbor_encode(v) for k, v in obj.items()
        )
    raise TypeError(f"unsupported CBOR encode type: {type(obj).__name__}")


# ---------------------------------------------------------------------------
# COSE public key parsing & WebAuthn verification
# ---------------------------------------------------------------------------

class WebAuthnError(ValueError):
    """Raised when a WebAuthn registration or assertion fails verification."""


def cose_to_public_key(cose_bytes: bytes) -> tuple[int, Any]:
    """Decode COSE_Key CBOR into (alg, cryptography public key)."""
    try:
        cose = cbor_decode(cose_bytes)
    except Exception as exc:
        raise WebAuthnError(f"无法解析 COSE 公钥: {exc}") from exc
    if not isinstance(cose, dict):
        raise WebAuthnError("COSE 公钥格式非法")

    kty = cose.get(1)
    alg = cose.get(3)

    # EC2 / ES256 (P-256) - Apple Passkey primary algorithm
    if kty == 2 and alg == -7:
        crv = cose.get(-1)
        x = cose.get(-2)
        y = cose.get(-3)
        if crv != 1 or not isinstance(x, bytes) or not isinstance(y, bytes):
            raise WebAuthnError("仅支持 P-256 (ES256) 椭圆曲线公钥")
        if len(x) != 32 or len(y) != 32:
            raise WebAuthnError("P-256 坐标长度非法")
        pub_numbers = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"),
            int.from_bytes(y, "big"),
            ec.SECP256R1(),
        )
        return -7, pub_numbers.public_key()

    # RSA / RS256
    if kty == 3 and alg == -257:
        n = cose.get(-1)
        e = cose.get(-2)
        if not isinstance(n, bytes) or not isinstance(e, bytes) or len(n) < 128 or len(n) > 512:
            raise WebAuthnError("RS256 公钥参数非法")
        pub_numbers = rsa.RSAPublicNumbers(
            int.from_bytes(e, "big"),
            int.from_bytes(n, "big"),
        )
        return -257, pub_numbers.public_key()

    raise WebAuthnError(f"不支持的 Passkey 公钥算法 (kty={kty}, alg={alg})")


def _origin_matches(actual_origin: str, expected_origins: set[str], rp_id: str) -> bool:
    actual = actual_origin.strip().rstrip("/").lower()
    if actual in {o.strip().rstrip("/").lower() for o in expected_origins if o}:
        return True
    # Allow https://<rp_id> (with optional port) and http://localhost for local dev
    parsed = urlsplit(actual)
    host = (parsed.hostname or "").lower()
    rp = rp_id.strip().lower()
    if parsed.scheme == "https" and host == rp:
        return True
    if parsed.scheme == "http" and host in ("localhost", "127.0.0.1") and rp in ("localhost", "127.0.0.1"):
        return True
    return False


def _parse_client_data(
    client_data_json_b64: str,
    *,
    expected_type: str,
    expected_challenge: str,
    expected_origins: set[str],
    expected_rp_id: str,
) -> bytes:
    try:
        raw = b64url_decode(client_data_json_b64)
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise WebAuthnError(f"clientDataJSON 解析失败: {exc}") from exc

    if data.get("type") != expected_type:
        raise WebAuthnError(f"clientDataJSON.type 不匹配: {data.get('type')}")
    if not hmac.compare_digest(str(data.get("challenge") or ""), expected_challenge):
        raise WebAuthnError("WebAuthn challenge 校验失败")
    if data.get("crossOrigin") is True:
        raise WebAuthnError("拒绝跨源 iframe 发起的 WebAuthn 认证")
    origin = str(data.get("origin") or "")
    if not _origin_matches(origin, expected_origins, expected_rp_id):
        raise WebAuthnError(f"WebAuthn origin 不匹配: {origin}")
    return raw


def _parse_auth_data_header(auth_data: bytes, expected_rp_id: str, require_uv: bool) -> dict[str, Any]:
    if len(auth_data) < 37:
        raise WebAuthnError("authenticatorData 长度不足")
    rp_id_hash = auth_data[:32]
    flags = auth_data[32]
    sign_count = struct.unpack("!I", auth_data[33:37])[0]

    expected_hash = hashlib.sha256(expected_rp_id.strip().lower().encode("utf-8")).digest()
    if not hmac.compare_digest(rp_id_hash, expected_hash):
        raise WebAuthnError("rpIdHash 校验失败")

    up = bool(flags & 0x01)
    uv = bool(flags & 0x04)
    be = bool(flags & 0x08)
    bs = bool(flags & 0x10)
    at = bool(flags & 0x40)

    if not up:
        raise WebAuthnError("缺少用户到场标志 (UP)")
    if require_uv and not uv:
        raise WebAuthnError("缺少用户生物识别/PIN验证标志 (UV)")

    return {
        "flags": flags,
        "sign_count": sign_count,
        "backup_eligible": be,
        "backup_state": bs,
        "attested_credential_data": at,
    }


def verify_registration_response(
    *,
    client_data_json_b64: str,
    attestation_object_b64: str,
    expected_challenge: str,
    expected_origins: set[str],
    expected_rp_id: str,
    require_uv: bool = True,
) -> dict[str, Any]:
    """Verify WebAuthn registration response and extract credential material."""
    _parse_client_data(
        client_data_json_b64,
        expected_type="webauthn.create",
        expected_challenge=expected_challenge,
        expected_origins=expected_origins,
        expected_rp_id=expected_rp_id,
    )
    try:
        att_obj = cbor_decode(b64url_decode(attestation_object_b64))
    except Exception as exc:
        raise WebAuthnError(f"attestationObject 解析失败: {exc}") from exc
    if not isinstance(att_obj, dict) or not isinstance(att_obj.get("authData"), bytes):
        raise WebAuthnError("attestationObject 缺少 authData")

    auth_data: bytes = att_obj["authData"]
    hdr = _parse_auth_data_header(auth_data, expected_rp_id, require_uv=require_uv)
    if not hdr["attested_credential_data"]:
        raise WebAuthnError("注册响应缺少 attestedCredentialData (AT)")
    if len(auth_data) < 55:
        raise WebAuthnError("attestedCredentialData 截断")

    aaguid_bytes = auth_data[37:53]
    cred_len = struct.unpack("!H", auth_data[53:55])[0]
    cred_end = 55 + cred_len
    if cred_len == 0 or cred_end > len(auth_data):
        raise WebAuthnError("credentialId 长度非法")
    cred_id_bytes = auth_data[55:cred_end]

    # Parse COSE public key and validate it is a supported ES256 / RS256 key
    cose_start = cred_end
    _, cose_end = cbor_decode_one(auth_data, cose_start)
    public_key_cose = auth_data[cose_start:cose_end]
    cose_to_public_key(public_key_cose)

    aaguid_hex = aaguid_bytes.hex()
    aaguid = (
        f"{aaguid_hex[0:8]}-{aaguid_hex[8:12]}-{aaguid_hex[12:16]}-"
        f"{aaguid_hex[16:20]}-{aaguid_hex[20:32]}"
    )

    return {
        "credential_id": b64url_encode(cred_id_bytes),
        "public_key_cose": public_key_cose,
        "sign_count": int(hdr["sign_count"]),
        "backup_eligible": bool(hdr["backup_eligible"]),
        "backup_state": bool(hdr["backup_state"]),
        "aaguid": aaguid,
    }


def verify_authentication_response(
    *,
    client_data_json_b64: str,
    authenticator_data_b64: str,
    signature_b64: str,
    public_key_cose: bytes,
    stored_sign_count: int,
    expected_challenge: str,
    expected_origins: set[str],
    expected_rp_id: str,
    require_uv: bool = True,
) -> dict[str, Any]:
    """Verify WebAuthn authentication assertion against stored COSE public key."""
    client_data_raw = _parse_client_data(
        client_data_json_b64,
        expected_type="webauthn.get",
        expected_challenge=expected_challenge,
        expected_origins=expected_origins,
        expected_rp_id=expected_rp_id,
    )
    auth_data = b64url_decode(authenticator_data_b64)
    signature = b64url_decode(signature_b64)
    hdr = _parse_auth_data_header(auth_data, expected_rp_id, require_uv=require_uv)

    alg, pub_key = cose_to_public_key(public_key_cose)
    signed_data = auth_data + hashlib.sha256(client_data_raw).digest()

    try:
        if alg == -7:
            pub_key.verify(signature, signed_data, ec.ECDSA(hashes.SHA256()))
        elif alg == -257:
            pub_key.verify(signature, signed_data, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise WebAuthnError(f"不支持的签名算法: {alg}")
    except InvalidSignature as exc:
        raise WebAuthnError("Passkey 签名验证失败") from exc

    new_count = int(hdr["sign_count"])
    # WebAuthn L3: synced passkeys (like iCloud Keychain) often report signCount == 0.
    # Only fail rollback if either stored or new counter is non-zero and new <= stored.
    if (stored_sign_count > 0 or new_count > 0) and new_count <= stored_sign_count:
        raise WebAuthnError("检测到异常 Passkey 计数器回退，已拒绝登录")

    return {
        "sign_count": new_count,
        "backup_eligible": bool(hdr["backup_eligible"]),
        "backup_state": bool(hdr["backup_state"]),
    }


# ---------------------------------------------------------------------------
# Minimal built-in HTTPS Passkey Auth Page for ASWebAuthenticationSession
# ---------------------------------------------------------------------------

DEFAULT_REDIRECT_URI = "poster://auth-callback"
ALLOWED_REDIRECT_URIS = frozenset({DEFAULT_REDIRECT_URI})


def sanitize_redirect_uri(raw: str) -> str:
    """严格白名单校验 Passkey 授权回调地址，杜绝开放重定向与授权码劫持。"""
    cleaned = str(raw or "").strip()
    if not cleaned:
        return DEFAULT_REDIRECT_URI
    if cleaned not in ALLOWED_REDIRECT_URIS:
        raise ValueError("不被允许的 redirect_uri")
    return cleaned


def _safe_inline_json(obj: Any) -> str:
    """将 JSON 安全转义后嵌入 HTML `<script>`，防止 `</script>` 与行分隔符逃逸注入。"""
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_passkey_auth_page(
    *,
    mode: str = "login",
    invite_code: str = "",
    bind_ticket: str = "",
    pkce_challenge: str = "",
    state: str = "",
    redirect_uri: str = DEFAULT_REDIRECT_URI,
    device_name: str = "",
    device_id: str = "",
    rp_name: str = "Poster",
    has_users: bool = True,
    allow_public_registration: bool = False,
    csp_nonce: str = "",
) -> str:
    """Minimal self-contained Passkey ceremony page for iOS ASWebAuthenticationSession."""
    safe_redirect = sanitize_redirect_uri(redirect_uri)
    if mode == "add" and bind_ticket:
        safe_mode = "add"
    elif mode == "register" or (not has_users):
        safe_mode = "register"
    else:
        safe_mode = "login"
    cfg = _safe_inline_json(
        {
            "mode": safe_mode,
            "inviteCode": invite_code,
            "bindTicket": bind_ticket,
            "pkceChallenge": pkce_challenge,
            "state": state,
            "redirectUri": safe_redirect,
            "deviceName": device_name,
            "deviceId": device_id,
            "hasUsers": bool(has_users),
            "allowPublicRegistration": bool(allow_public_registration),
        }
    )
    title = html.escape(rp_name or "Poster")
    nonce_attr = f' nonce="{html.escape(csp_nonce, quote=True)}"' if csp_nonce else ""
    return f"""<!DOCTYPE html>
<html lang="zh-CN" data-theme="auto">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0,maximum-scale=1.0,minimum-scale=1.0,user-scalable=no,viewport-fit=cover">
<title>{title} · 通行密钥</title>
<meta name="theme-color" content="#f2f2f7" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#000000" media="(prefers-color-scheme: dark)">
<script{nonce_attr}>try{{var t=localStorage.getItem('aui_theme_mode');if(t==='light'||t==='dark')document.documentElement.setAttribute('data-theme',t);}}catch(e){{}}</script>
<link rel="stylesheet" href="/admin/assets/aui.bundle.css">
<style>
html,body{{touch-action:manipulation;-webkit-text-size-adjust:100%;text-size-adjust:100%;overscroll-behavior-x:none}}
button,a,input,select,textarea,label{{touch-action:manipulation}}
@media (max-width:768px),(pointer:coarse){{input,select,textarea,.form-control{{font-size:16px!important}}}}
body{{min-height:100dvh;display:flex;align-items:center;justify-content:center;padding:max(24px,env(safe-area-inset-top,24px)) 20px max(24px,env(safe-area-inset-bottom,24px))}}
.pk-card{{width:100%;max-width:400px;background:var(--modal-bg);backdrop-filter:var(--glass-thick);-webkit-backdrop-filter:var(--glass-thick);border:1px solid var(--border);border-radius:22px;padding:28px 24px;box-shadow:var(--shadow-lg),var(--glass-rim)}}
.pk-logo{{width:52px;height:52px;border-radius:16px;background:var(--accent-bg);color:var(--accent);display:flex;align-items:center;justify-content:center;margin:0 auto 14px}}
.pk-title{{margin:0 0 18px;font-size:21px;font-weight:700;text-align:center;letter-spacing:-0.02em}}
.pk-btn{{width:100%;justify-content:center;padding:12px 16px;font-size:15px;border-radius:12px;margin-top:6px}}
.pk-btn.sec{{margin-top:10px;background:var(--surface-2,rgba(120,120,128,.12));color:var(--text-primary,inherit);border:1px solid var(--border)}}
.pk-hint{{margin:0 0 14px;padding:10px 12px;border-radius:12px;background:var(--surface-2,rgba(120,120,128,.08));color:var(--text-sec);font-size:12.5px;line-height:1.5}}
.pk-link-row{{display:flex;justify-content:center;align-items:center;gap:14px;flex-wrap:wrap;margin-top:14px}}
.pk-link{{background:none;border:none;color:var(--accent);font-size:13.5px;font-weight:500;cursor:pointer;padding:4px 6px}}
.pk-link.sec{{color:var(--text-sec)}}
.pk-msg{{margin-top:12px;font-size:13px;line-height:1.5;text-align:center;color:var(--text-sec);min-height:18px;word-break:break-word}}
.pk-msg.err{{color:var(--danger)}}
.hidden{{display:none!important}}
</style>
</head>
<body>
<div class="pk-card">
  <div class="pk-logo"><svg class="aui-icon lg" viewBox="0 0 24 24"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg></div>
  <h1 class="pk-title">{title}</h1>
  <div id="pane-login">
    <button id="btn-login" class="pill-btn accent pk-btn" type="button">使用面容 / 触控 ID 登录</button>
    <div id="login-links" class="pk-link-row">
      <button id="btn-go-open-reg" class="pk-link hidden" type="button">新用户？创建通行密钥</button>
      <button id="btn-go-invite-reg" class="pk-link sec" type="button">使用邀请码注册</button>
    </div>
  </div>
  <div id="pane-reg" class="hidden">
    <div id="add-hint" class="pk-hint hidden">Apple 通行密钥已随 iCloud 钥匙串自动跨设备同步；如需添加备用密钥，可使用硬件安全密钥、其他密码管理器或另一台设备绑定。</div>
    <div id="field-invite" class="form-group"><label class="form-label">邀请码</label><input id="inp-invite" class="form-control mono" placeholder="pinv_..." autocomplete="off"></div>
    <div id="field-user" class="form-group"><label class="form-label" id="lbl-user">用户名</label><input id="inp-user" class="form-control" placeholder="例如：alice" autocomplete="username"></div>
    <div class="form-group"><label class="form-label">密钥名称</label><input id="inp-name" class="form-control" placeholder="可选，例如：YubiKey / 备用手机" autocomplete="off"></div>
    <button id="btn-reg" class="pill-btn accent pk-btn" type="button">创建通行密钥并登录</button>
    <button id="btn-reg-cross" class="pill-btn pk-btn sec hidden" type="button">使用安全密钥 / 另一台设备绑定</button>
    <div id="reg-links" class="pk-link-row">
      <button id="btn-toggle-invite" class="pk-link sec hidden" type="button">使用邀请码 / 恢复码</button>
      <button id="btn-back-login" class="pk-link hidden" type="button">返回通行密钥登录</button>
    </div>
  </div>
  <div id="status" class="pk-msg"></div>
</div>
<script id="pk-cfg" type="application/json">{cfg}</script>
<script src="/admin/assets/aui.bundle.js"></script>
<script{nonce_attr}>
const $ = id => document.getElementById(id);
const CFG = JSON.parse(($('pk-cfg') && $('pk-cfg').textContent) || '{{}}');
let showOptionalInvite = !!CFG.inviteCode;
(function lockMobileZoom() {{
  const block = e => {{ e.preventDefault(); }};
  document.addEventListener('gesturestart', block, {{ passive: false }});
  document.addEventListener('gesturechange', block, {{ passive: false }});
  document.addEventListener('gestureend', block, {{ passive: false }});
  document.addEventListener('touchstart', e => {{ if (e.touches && e.touches.length > 1) e.preventDefault(); }}, {{ passive: false }});
  document.addEventListener('touchmove', e => {{ if (e.touches && e.touches.length > 1) e.preventDefault(); }}, {{ passive: false }});
  let lastTapAt = 0;
  document.addEventListener('touchend', e => {{
    const now = Date.now();
    if (now - lastTapAt <= 300 && !(e.target && e.target.closest && e.target.closest('button,a,input,select,textarea,label'))) {{
      e.preventDefault();
    }}
    lastTapAt = now;
  }}, {{ passive: false }});
}})();
const b64ToBuf = s => {{
  const p = s.replace(/-/g,'+').replace(/_/g,'/') + '='.repeat((4 - s.length % 4) % 4);
  const bin = atob(p); const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}};
const bufToB64 = buf => {{
  const bytes = new Uint8Array(buf); let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
}};
const setStatus = (t, isErr) => {{
  const el = $('status'); el.textContent = t || ''; el.className = isErr ? 'pk-msg err' : 'pk-msg';
}};
let currentMode = CFG.mode;
let autoLoginTried = false;
function setTab(mode) {{
  currentMode = mode;
  const isAdd = mode === 'add';
  const isReg = mode === 'register' || isAdd;
  const isBootstrap = !CFG.hasUsers;
  const canDirectReg = isBootstrap || !!CFG.allowPublicRegistration;
  const needInviteField = !isAdd && (!canDirectReg || showOptionalInvite);

  $('btn-go-open-reg').classList.toggle('hidden', !CFG.allowPublicRegistration || isBootstrap);
  $('btn-go-invite-reg').textContent = CFG.allowPublicRegistration ? '邀请码 / 恢复码' : '使用邀请码注册';

  $('add-hint').classList.toggle('hidden', !isAdd);
  $('btn-reg-cross').classList.toggle('hidden', !isAdd);
  $('inp-name').placeholder = isAdd ? '可选，例如：YubiKey / 备用手机' : '可选，例如：iCloud 钥匙串';
  $('field-invite').classList.toggle('hidden', !needInviteField);
  $('field-user').classList.toggle('hidden', isAdd);
  $('lbl-user').textContent = isBootstrap ? '管理员用户名' : '用户名';
  $('inp-user').placeholder = isBootstrap ? '例如：admin' : '例如：alice';
  $('btn-toggle-invite').classList.toggle('hidden', isAdd || !canDirectReg || showOptionalInvite || isBootstrap);
  $('btn-back-login').classList.toggle('hidden', isAdd || isBootstrap);
  $('btn-reg').textContent = isAdd
    ? '绑定新的通行密钥'
    : (isBootstrap ? '创建管理员通行密钥' : '创建通行密钥并登录');

  $('pane-login').classList.toggle('hidden', isReg);
  $('pane-reg').classList.toggle('hidden', !isReg);
  setStatus('');
}}
$('btn-go-open-reg').onclick = () => {{ showOptionalInvite = false; setTab('register'); $('inp-user').focus(); }};
$('btn-go-invite-reg').onclick = () => {{ showOptionalInvite = true; setTab('register'); $('inp-invite').focus(); }};
$('btn-toggle-invite').onclick = () => {{ showOptionalInvite = true; setTab('register'); $('inp-invite').focus(); }};
$('btn-back-login').onclick = () => {{ setTab('login'); }};
if (CFG.inviteCode) $('inp-invite').value = CFG.inviteCode;
setTab(CFG.mode);
['inp-invite', 'inp-user', 'inp-name'].forEach(id => {{
  const el = $(id);
  if (el) el.addEventListener('keydown', e => {{ if (e.key === 'Enter') $('btn-reg').click(); }});
}});

function finishRedirect(data) {{
  if (data.auth_code && CFG.redirectUri === 'poster://auth-callback') {{
    let target = CFG.redirectUri + '?code=' + encodeURIComponent(data.auth_code);
    if (CFG.state) target += '&state=' + encodeURIComponent(CFG.state);
    setStatus('认证成功，正在返回 Poster…');
    window.location.href = target;
    return;
  }}
  setStatus('通行密钥认证成功');
}}

async function postJson(url, body) {{
  const res = await fetch(url, {{
    method: 'POST',
    headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify(body),
  }});
  const data = await res.json().catch(() => ({{}}));
  if (!res.ok) throw new Error(data.message || data.error || ('请求失败 ' + res.status));
  return data;
}}

function formatPasskeyError(e, isAdd, isLogin) {{
  const name = (e && e.name) ? String(e.name) : '';
  const msg = (e && e.message) ? String(e.message) : '';
  if (name === 'InvalidStateError' || /invalid state/i.test(msg)) {{
    if (isAdd) {{
      return '当前设备 / iCloud 钥匙串已绑定过此账号的通行密钥（同一 iCloud 账号会自动同步，无需重复绑定）。如需添加备用密钥，请点击上方「使用安全密钥 / 另一台设备绑定」或选择其他密码管理器。';
    }}
    return '当前设备已存在该账号的通行密钥，请直接返回使用通行密钥登录。';
  }}
  if (name === 'NotAllowedError') {{
    return isLogin ? '已取消登录或认证超时' : '已取消通行密钥创建或操作超时';
  }}
  if (name === 'SecurityError') {{
    return '当前访问地址不支持通行密钥，请确认使用 HTTPS 域名访问';
  }}
  if (name === 'AbortError') {{
    return '通行密钥操作已中断，请重试';
  }}
  return msg || (isLogin ? '认证已取消' : '注册已取消');
}}

async function runPasskeyLogin(isAuto) {{
  if (!window.PublicKeyCredential) {{
    if (!isAuto) setStatus('当前环境不支持通行密钥', true);
    return;
  }}
  if ($('btn-login').disabled) return;
  $('btn-login').disabled = true;
  setStatus('正在拉起通行密钥…');
  try {{
    const opt = await postJson('/api/app/auth/passkey/login/options', {{}});
    const pub = opt.publicKey;
    pub.challenge = b64ToBuf(pub.challenge);
    if (pub.allowCredentials) pub.allowCredentials = pub.allowCredentials.map(c => ({{...c, id: b64ToBuf(c.id)}}));
    const cred = await navigator.credentials.get({{publicKey: pub}});
    const res = await postJson('/api/app/auth/passkey/login/verify', {{
      challenge_id: opt.challenge_id,
      credential: {{
        id: cred.id,
        rawId: bufToB64(cred.rawId),
        type: cred.type,
        response: {{
          clientDataJSON: bufToB64(cred.response.clientDataJSON),
          authenticatorData: bufToB64(cred.response.authenticatorData),
          signature: bufToB64(cred.response.signature),
          userHandle: cred.response.userHandle ? bufToB64(cred.response.userHandle) : ''
        }}
      }},
      pkce_challenge: CFG.pkceChallenge,
      redirect_uri: CFG.redirectUri,
      device_name: CFG.deviceName,
      device_id: CFG.deviceId
    }});
    finishRedirect(res);
  }} catch (e) {{
    if (isAuto) {{
      setStatus('');
    }} else {{
      setStatus(formatPasskeyError(e, false, true), true);
    }}
  }} finally {{
    $('btn-login').disabled = false;
  }}
}}
$('btn-login').onclick = () => runPasskeyLogin(false);
if (currentMode === 'login' && CFG.hasUsers && !autoLoginTried) {{
  autoLoginTried = true;
  setTimeout(() => runPasskeyLogin(true), 120);
}}

async function runPasskeyRegister(attachment) {{
  if (!window.PublicKeyCredential) return setStatus('当前环境不支持通行密钥', true);
  const isAdd = CFG.mode === 'add' && !!CFG.bindTicket;
  const canDirectReg = !CFG.hasUsers || !!CFG.allowPublicRegistration;
  const invite = $('inp-invite').value.trim();
  const username = $('inp-user').value.trim();
  const fallbackName = attachment === 'cross-platform' ? '备用安全密钥' : (CFG.deviceName || 'iCloud 钥匙串');
  const passkeyName = $('inp-name').value.trim() || fallbackName;
  if (!isAdd && !canDirectReg && !invite) return setStatus('请输入邀请码', true);
  if (!isAdd && !invite && !username) return setStatus('请输入用户名', true);
  $('btn-reg').disabled = true;
  $('btn-reg-cross').disabled = true;
  setStatus(attachment === 'cross-platform' ? '请连接安全密钥或使用另一台设备扫码…' : '正在创建通行密钥…');
  try {{
    const optBody = isAdd
      ? {{ flow: 'add', bind_ticket: CFG.bindTicket, ...(attachment ? {{ authenticator_attachment: attachment }} : {{}}) }}
      : {{ flow: 'signup', username, display_name: username, ...(invite ? {{ invite_code: invite }} : {{}}), ...(attachment ? {{ authenticator_attachment: attachment }} : {{}}) }};
    const opt = await postJson('/api/app/auth/passkey/register/options', optBody);
    const pub = opt.publicKey;
    pub.challenge = b64ToBuf(pub.challenge);
    pub.user.id = b64ToBuf(pub.user.id);
    if (pub.excludeCredentials) pub.excludeCredentials = pub.excludeCredentials.map(c => ({{...c, id: b64ToBuf(c.id)}}));
    const cred = await navigator.credentials.create({{publicKey: pub}});
    const transports = cred.response.getTransports ? cred.response.getTransports() : ['internal'];
    const res = await postJson('/api/app/auth/passkey/register/verify', {{
      challenge_id: opt.challenge_id,
      name: passkeyName,
      credential: {{
        id: cred.id,
        rawId: bufToB64(cred.rawId),
        type: cred.type,
        transports,
        response: {{
          clientDataJSON: bufToB64(cred.response.clientDataJSON),
          attestationObject: bufToB64(cred.response.attestationObject)
        }}
      }},
      pkce_challenge: CFG.pkceChallenge,
      redirect_uri: CFG.redirectUri,
      device_name: CFG.deviceName,
      device_id: CFG.deviceId
    }});
    finishRedirect(res);
  }} catch (e) {{
    setStatus(formatPasskeyError(e, isAdd, false), true);
  }} finally {{
    $('btn-reg').disabled = false;
    $('btn-reg-cross').disabled = false;
  }}
}}
$('btn-reg').onclick = () => runPasskeyRegister('');
$('btn-reg-cross').onclick = () => runPasskeyRegister('cross-platform');
</script>
</body>
</html>"""
