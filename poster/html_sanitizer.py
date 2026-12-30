"""URL safety checks, dual-layer HTML/CSS whitelist sanitization & notification text extraction."""
from __future__ import annotations

from datetime import datetime
import hashlib
import html as _html_mod
from html.parser import HTMLParser
import ipaddress
import json
import os
import re
import time
from typing import Any
import urllib.parse

from .schema import (
    LIMITS,
    VALID_HTML_MODES,
    _CTRL_SINGLE_RE,
    _DANGEROUS_CSS_RE,
    _HTML_DROP_CONTENT_TAGS,
    _HTML_INLINE_ALLOWED_TAGS,
    _HTML_SANDBOX_FORBIDDEN_TAGS,
    _HTML_VOID_TAGS,
    _LOCAL_MEDIA_PATH_RE,
    _PRIVATE_HOSTNAMES,
    _SAFE_CSS_COLOR_FUNC_RE,
    _SAFE_CSS_PROPS,
    _SAFE_DISPLAY_VALUES,
    _SAFE_HTML_BGCOLOR_RE,
    _SANDBOX_CSS_BANNED_PROP_RE,
    _WS_COLLAPSE_RE,
)


def to_scalar_str(*args: Any, **kwargs: Any) -> str:
    from .schema import to_scalar_str as _impl
    return _impl(*args, **kwargs)


def sanitize_single_line(*args: Any, **kwargs: Any) -> str:
    from .schema import sanitize_single_line as _impl
    return _impl(*args, **kwargs)


def sanitize_multiline(*args: Any, **kwargs: Any) -> str:
    from .schema import sanitize_multiline as _impl
    return _impl(*args, **kwargs)

def allow_private_outbound() -> bool:
    return os.getenv("POSTER_ALLOW_PRIVATE_WEBHOOKS", "").strip().lower() in {"1", "true", "yes"}


def is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return not ip_obj.is_global


def safe_http_url(url: Any, *, allow_private: bool | None = None) -> str:
    """Validate http/https URL syntax, strip control characters, and filter private literals."""
    if isinstance(url, dict):
        url = url.get("url") or url.get("src") or ""
    raw = _CTRL_SINGLE_RE.sub("", to_scalar_str(url, "")).strip()
    if not raw or len(raw) > 4096:
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return ""
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return ""
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return ""
    permit_private = allow_private_outbound() if allow_private is None else allow_private
    if not permit_private:
        if host in _PRIVATE_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
            return ""
        try:
            ip_obj = ipaddress.ip_address(host)
            if is_forbidden_ip(ip_obj):
                return ""
        except ValueError:
            pass
    return raw


def safe_media_url(url: Any, *, allow_private: bool = True) -> str:
    """Allow safe http(s) URLs or local uploaded /media/<hash>.<ext> paths.

    Sandbox HTML passes allow_private=False: local /media paths stay allowed
    (they are same-origin relative), but remote URLs must be public-only.
    """
    if isinstance(url, dict):
        url = url.get("url") or url.get("src") or ""
    raw = _CTRL_SINGLE_RE.sub("", to_scalar_str(url, "")).strip()
    if not raw or len(raw) > 4096:
        return ""
    if _LOCAL_MEDIA_PATH_RE.fullmatch(raw):
        return raw
    return safe_http_url(raw, allow_private=allow_private)


def safe_sandbox_link(url: Any) -> str:
    """M1/L4: sandbox <a href> must be public-only and prefer https.

    allow_private=False rejects private/loopback literals and known internal
    hostnames; an http:// link is upgraded to https:// so a sandbox card never
    emits a cleartext navigation.
    """
    u = safe_http_url(url, allow_private=False)
    if not u:
        return ""
    if u.lower().startswith("http://"):
        u = "https://" + u[7:]
    return u


_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_EXTRA_DANGEROUS_CSS_RE = re.compile(
    r"(?:url|image-set|cross-fade|element|expression)\s*\(|\\|/\*",
    re.IGNORECASE,
)


def _sanitize_inline_style(style_raw: str) -> str:
    if not style_raw:
        return ""
    safe_decls: list[str] = []
    for part in style_raw.split(";"):
        if ":" not in part:
            continue
        prop, val = part.split(":", 1)
        p = prop.strip().lower()
        # 剥离合法 CSS 注释后再校验，并直接拒绝含反斜杠转义（如 \75rl(...)）或未闭合注释的值。
        if "\\" in val:
            continue
        stripped_val = _CSS_COMMENT_RE.sub("", val)
        if "/*" in stripped_val or "*/" in stripped_val:
            continue
        v = _WS_COLLAPSE_RE.sub(" ", stripped_val).strip()
        if not p or not v or p not in _SAFE_CSS_PROPS:
            continue
        if len(v) > 200 or _DANGEROUS_CSS_RE.search(v) or _EXTRA_DANGEROUS_CSS_RE.search(v):
            continue
        if p == "display" and v.lower() not in _SAFE_DISPLAY_VALUES:
            continue
        safe_decls.append(f"{p}:{v}")
        if len(safe_decls) >= 32:
            break
    return ";".join(safe_decls)


def _sanitize_sandbox_css(css_raw: str) -> str:
    """Whitelist sandbox CSS: only simple selectors and known-safe declarations survive.

    A blacklist cannot reliably block ``url/*x*/(...)``, ``u\\72l(...)`` or future
    CSS functions. We strip comments first, then rebuild each declaration block
    from a property whitelist and reject any value containing escapes, function
    syntax, ``@`` or dangerous tokens.
    """
    if not css_raw:
        return ""
    cleaned = re.sub(r"/\*.*?\*/", "", css_raw, flags=re.DOTALL)
    cleaned = re.sub(r"@import[^;]*;?", "", cleaned, flags=re.IGNORECASE)
    if _DANGEROUS_CSS_RE.search(cleaned):
        # Drop at-rules and any block whose raw text contains a dangerous token;
        # declarations are rebuilt below, so nothing user-supplied is copied verbatim.
        cleaned = re.sub(r"@[a-z-]+[^;{]*[;{]", "", cleaned, flags=re.IGNORECASE)
    safe_blocks: list[str] = []
    for match in re.finditer(r"([^{}]+)\{([^{}]*)\}", cleaned):
        selector = match.group(1).strip()
        if not selector or "@" in selector or not re.fullmatch(r"[A-Za-z0-9_#.\-:>+~*,\s\[\]=\"']+", selector):
            continue
        decls: list[str] = []
        for part in match.group(2).split(";"):
            if ":" not in part:
                continue
            prop, val = part.split(":", 1)
            p = prop.strip().lower()
            v = _WS_COLLAPSE_RE.sub(" ", val).strip()
            if not p or not v or p not in _SAFE_CSS_PROPS:
                continue
            if len(v) > 200 or "\\" in v or "@" in v or "<" in v or ">" in v:
                continue
            if "(" in v or ")" in v:
                stripped_parens = _SAFE_CSS_COLOR_FUNC_RE.sub("", v)
                if "(" in stripped_parens or ")" in stripped_parens:
                    continue
            if _DANGEROUS_CSS_RE.search(v):
                continue
            if _SANDBOX_CSS_BANNED_PROP_RE.search(f"{p}:{v};"):
                continue
            if p == "display" and v.lower() not in _SAFE_DISPLAY_VALUES:
                continue
            decls.append(f"{p}:{v}")
            if len(decls) >= 32:
                break
        if decls:
            safe_blocks.append(f"{selector}{{{';'.join(decls)};}}")
        if len("".join(safe_blocks)) >= 50_000:
            break
    return "".join(safe_blocks)[:50_000]


class _SafeHTMLSanitizer(HTMLParser):
    def __init__(self, *, mode: str = "inline") -> None:
        super().__init__(convert_charrefs=True)
        self.mode = mode if mode in VALID_HTML_MODES else "inline"
        self.out: list[str] = []
        self._skip_depth = 0
        self._head_depth = 0
        self._in_style = False
        self._style_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if self._skip_depth > 0:
            if t not in _HTML_VOID_TAGS:
                self._skip_depth += 1
            return
        if self.mode == "sandbox" and t == "head":
            self._head_depth += 1
            return
        if self.mode == "sandbox" and t == "style":
            self._in_style = True
            self._style_buf = []
            return
        if t in _HTML_DROP_CONTENT_TAGS or (self.mode == "inline" and t == "style"):
            if t not in _HTML_VOID_TAGS:
                self._skip_depth = 1
            return
        if self._head_depth > 0:
            return
        if self.mode == "inline":
            if t not in _HTML_INLINE_ALLOWED_TAGS:
                return
        else:
            if t in _HTML_SANDBOX_FORBIDDEN_TAGS or not re.fullmatch(r"[a-z][a-z0-9-]{0,24}", t):
                return

        clean_attrs: list[str] = []
        has_target = False
        has_rel = False
        for k_raw, v_raw in attrs:
            if not k_raw:
                continue
            k = k_raw.lower().strip()
            if k.startswith("on") or k in {"srcdoc", "formaction", "xmlns"}:
                continue
            v = "" if v_raw is None else _CTRL_SINGLE_RE.sub("", v_raw).strip()
            if k == "style":
                st = _sanitize_inline_style(v)
                if st:
                    clean_attrs.append(f'style="{_html_mod.escape(st, quote=True)}"')
            elif k == "href" and t == "a":
                if v.lower().startswith("mailto:"):
                    clean_attrs.append(f'href="{_html_mod.escape(v[:320], quote=True)}"')
                else:
                    # M1/L4：sandbox 链接禁私网且优先 https；inline 保持原行为。
                    u = safe_sandbox_link(v) if self.mode == "sandbox" else safe_http_url(v, allow_private=True)
                    if u:
                        clean_attrs.append(f'href="{_html_mod.escape(u, quote=True)}"')
            elif k == "src" and t == "img":
                # 统一禁止内网/私网地址图片，仅允许本地 /media 与公网图片，防止客户端内网探测。
                u = safe_media_url(v, allow_private=False)
                if u:
                    clean_attrs.append(f'src="{_html_mod.escape(u, quote=True)}"')
            elif k in {"alt", "title", "dir", "lang", "align"}:
                if v:
                    clean_attrs.append(f'{k}="{_html_mod.escape(v[:300], quote=True)}"')
            elif k in {"width", "height", "colspan", "rowspan"} and t in {"img", "td", "th", "table", "col"}:
                if re.fullmatch(r"\d{1,4}%?", v):
                    clean_attrs.append(f'{k}="{v}"')
            elif k in {"cellpadding", "cellspacing", "border"} and t == "table":
                if re.fullmatch(r"\d{1,3}", v):
                    clean_attrs.append(f'{k}="{v}"')
            elif k == "valign" and t in {"tr", "td", "th", "tbody", "thead", "tfoot"}:
                if v.lower() in {"top", "middle", "bottom", "baseline"}:
                    clean_attrs.append(f'valign="{v.lower()}"')
            elif k == "bgcolor" and t in {"table", "tr", "td", "th", "tbody", "thead", "tfoot", "div", "section"}:
                if _SAFE_HTML_BGCOLOR_RE.fullmatch(v):
                    clean_attrs.append(f'bgcolor="{v}"')
            elif k == "open" and t == "details":
                clean_attrs.append("open")
            elif self.mode == "sandbox" and k in {"class", "id"}:
                if re.fullmatch(r"[a-zA-Z0-9_\-\s]{1,120}", v):
                    clean_attrs.append(f'{k}="{_html_mod.escape(v, quote=True)}"')
            elif k == "target" and t == "a":
                has_target = True
            elif k == "rel" and t == "a":
                has_rel = True

        if t == "a":
            if not has_target:
                clean_attrs.append('target="_blank"')
            if not has_rel:
                clean_attrs.append('rel="noopener noreferrer"')
        elif t == "img":
            clean_attrs.append('loading="lazy"')

        attr_str = (" " + " ".join(clean_attrs)) if clean_attrs else ""
        self.out.append(f"<{t}{attr_str}>")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._in_style:
            if t == "style":
                css = _sanitize_sandbox_css("".join(self._style_buf))
                if css.strip():
                    self.out.append(f"<style>{css}</style>")
                self._in_style = False
                self._style_buf = []
            return
        if self._skip_depth > 0:
            if t not in _HTML_VOID_TAGS:
                self._skip_depth = max(0, self._skip_depth - 1)
            return
        if t == "head" and self._head_depth > 0:
            self._head_depth = max(0, self._head_depth - 1)
            return
        if self._head_depth > 0:
            return
        if t in _HTML_VOID_TAGS:
            return
        if self.mode == "inline":
            if t not in _HTML_INLINE_ALLOWED_TAGS:
                return
        else:
            if t in _HTML_SANDBOX_FORBIDDEN_TAGS or not re.fullmatch(r"[a-z][a-z0-9-]{0,24}", t):
                return
        self.out.append(f"</{t}>")

    def handle_data(self, data: str) -> None:
        if self._in_style:
            self._style_buf.append(data)
            return
        if self._skip_depth > 0 or self._head_depth > 0:
            return
        self.out.append(_html_mod.escape(data, quote=False))


class _HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.chunks: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in {"script", "style", "noscript"}:
            self._skip += 1
        elif t in {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "figcaption"}:
            self.chunks.append(" ")
        elif t == "img":
            for k, v in attrs:
                if k.lower() == "alt" and v and v.strip():
                    self.chunks.append(f" {v.strip()} ")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "noscript"} and self._skip > 0:
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        if self._skip == 0 and data:
            self.chunks.append(data)


def sanitize_html(raw_html: Any, *, mode: str = "inline", max_len: int = LIMITS["html"]) -> str:
    src = sanitize_multiline(raw_html, max_len, strip_edges=True)
    if not src:
        return ""
    parser = _SafeHTMLSanitizer(mode=mode)
    parser.feed(src)
    parser.close()
    return "".join(parser.out).strip()[:max_len]


_HTML_DISPLAY_NONE_RE = re.compile(r"(?:^|;)\s*display\s*:\s*none\b", re.IGNORECASE)
_HTML_BLOCK_BREAK_TAGS: set[str] = {
    "p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6",
    "section", "article", "figcaption", "blockquote", "hr", "dt", "dd",
}


class _HTMLMultilineTextExtractor(HTMLParser):
    """Extract readable multi-line plain text from HTML for lockscreen notifications."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.chunks: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if self._skip_depth > 0:
            if t not in _HTML_VOID_TAGS:
                self._skip_depth += 1
            return
        if t in {"script", "style", "noscript", "head", "title"}:
            if t not in _HTML_VOID_TAGS:
                self._skip_depth = 1
            return
        for k, v in attrs:
            if k and k.lower() == "style" and v and _HTML_DISPLAY_NONE_RE.search(v):
                if t not in _HTML_VOID_TAGS:
                    self._skip_depth = 1
                return
            if k and k.lower() == "hidden":
                if t not in _HTML_VOID_TAGS:
                    self._skip_depth = 1
                return
        if t in _HTML_BLOCK_BREAK_TAGS:
            self.chunks.append("\n")
            if t == "li":
                self.chunks.append("• ")
        elif t in {"td", "th"}:
            self.chunks.append(" ")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._skip_depth > 0:
            if t not in _HTML_VOID_TAGS:
                self._skip_depth = max(0, self._skip_depth - 1)
            return
        if t in _HTML_BLOCK_BREAK_TAGS and t != "br":
            self.chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self.chunks.append(data)


def strip_html_multiline(raw_html: str) -> str:
    if not raw_html:
        return ""
    ext = _HTMLMultilineTextExtractor()
    ext.feed(raw_html)
    ext.close()
    raw_lines = "".join(ext.chunks).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    lines = [_WS_COLLAPSE_RE.sub(" ", ln).strip() for ln in raw_lines]
    return "\n".join(ln for ln in lines if ln)


def strip_markdown_multiline(text: str) -> str:
    if not text:
        return ""
    s = str(text).replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(r"```[\s\S]*?```", "\n", s)
    s = re.sub(r"`([^`]+)`", r"\1", s)
    s = re.sub(r"!\[[^\]]*\]\([^)]+\)", "", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    out_lines: list[str] = []
    for raw_ln in s.split("\n"):
        ln = raw_ln.strip()
        if not ln:
            continue
        if re.fullmatch(r"[-*_]{3,}", ln):
            continue
        is_bullet = bool(re.match(r"^[-*+]\s+", ln))
        ln = re.sub(r"^#{1,6}\s+", "", ln)
        ln = re.sub(r"^>\s*", "", ln)
        ln = re.sub(r"^[-*+]\s+", "", ln)
        ln = re.sub(r"[*_~]+", "", ln)
        ln = _WS_COLLAPSE_RE.sub(" ", ln).strip()
        if not ln:
            continue
        out_lines.append(f"• {ln}" if is_bullet else ln)
    return "\n".join(out_lines)


def _format_notification_body(
    msg: dict[str, Any],
    *,
    title: str = "",
    max_len: int = 260,
    max_lines: int = 6,
) -> str:
    """Build a clean, multi-line lockscreen notification body preserving visual structure."""
    raw_lines: list[str] = []

    body_text = str(msg.get("body") or "").strip()
    if body_text:
        cleaned_body = strip_markdown_multiline(body_text)
        if cleaned_body:
            raw_lines.extend(cleaned_body.split("\n"))

    if not raw_lines and isinstance(msg.get("blocks"), list):
        for blk in msg.get("blocks") or []:
            if not isinstance(blk, dict):
                continue
            btype = str(blk.get("type") or "")
            if btype == "html" and blk.get("html"):
                txt = strip_html_multiline(str(blk["html"]))
                if txt:
                    raw_lines.extend(txt.split("\n"))
            elif btype == "markdown" and blk.get("text"):
                txt = strip_markdown_multiline(str(blk["text"]))
                if txt:
                    raw_lines.extend(txt.split("\n"))
            elif btype == "bilingual":
                src = str(blk.get("translation") or blk.get("original") or "")
                txt = strip_markdown_multiline(src)
                if txt:
                    raw_lines.extend(txt.split("\n"))
            elif btype == "hero_kpi":
                lbl = sanitize_single_line(blk.get("label") or "", 40)
                val = sanitize_single_line(blk.get("value") or "", 24)
                unit = sanitize_single_line(blk.get("unit") or "", 12)
                delta = sanitize_single_line(blk.get("delta") or "", 20)
                if lbl or val:
                    part = f"{lbl}：{val}{unit}" if lbl else f"{val}{unit}"
                    if delta:
                        part = f"{part} ({delta})"
                    raw_lines.append(part)
            elif btype in {"metrics", "stat_grid"} and isinstance(blk.get("items"), list):
                for it in (blk.get("items") or [])[:4]:
                    if not isinstance(it, dict):
                        continue
                    lbl = sanitize_single_line(it.get("label") or it.get("key") or "", 32)
                    val = sanitize_single_line(it.get("value") or "", 24)
                    unit = sanitize_single_line(it.get("unit") or "", 10)
                    delta = sanitize_single_line(it.get("delta") or "", 16)
                    if lbl and val:
                        line = f"{lbl}：{val}{unit}"
                        if delta:
                            line = f"{line} ({delta})"
                        raw_lines.append(line)
            elif btype == "callout":
                ct = sanitize_single_line(blk.get("title") or "", 40)
                cx = sanitize_single_line(blk.get("text") or "", 120)
                if ct and cx:
                    raw_lines.append(f"{ct}：{cx}")
                elif cx:
                    raw_lines.append(cx)
            elif btype == "progress":
                lbl = sanitize_single_line(blk.get("label") or "", 40)
                pct = blk.get("percent")
                st = sanitize_single_line(blk.get("status") or "", 32)
                if lbl and pct is not None:
                    raw_lines.append(f"{lbl}：{pct}%{' · ' + st if st else ''}")
            elif btype == "timeline" and isinstance(blk.get("items"), list):
                for it in (blk.get("items") or [])[:3]:
                    if not isinstance(it, dict):
                        continue
                    tt = sanitize_single_line(it.get("time") or "", 16)
                    tl = sanitize_single_line(it.get("title") or it.get("text") or "", 64)
                    if tl:
                        raw_lines.append(f"{tt} {tl}".strip())
            if len(raw_lines) >= max_lines + 2:
                break

    if not raw_lines:
        summary_raw = str(msg.get("summary") or "").replace("\r\n", "\n").replace("\r", "\n")
        for ln in summary_raw.split("\n"):
            cleaned = _WS_COLLAPSE_RE.sub(" ", _CTRL_SINGLE_RE.sub(" ", ln)).strip()
            if cleaned:
                raw_lines.append(cleaned)

    norm_title = _WS_COLLAPSE_RE.sub(" ", str(title or "")).strip().lower()
    deduped: list[str] = []
    for ln in raw_lines:
        clean_ln = _WS_COLLAPSE_RE.sub(" ", _CTRL_SINGLE_RE.sub(" ", ln)).strip()
        if not clean_ln:
            continue
        if not deduped and norm_title and clean_ln.lower() == norm_title:
            continue
        if deduped and deduped[-1] == clean_ln:
            continue
        deduped.append(clean_ln)
        if len(deduped) >= max_lines:
            break

    if not deduped:
        return ""
    joined = "\n".join(deduped)
    if len(joined) <= max_len:
        return joined
    clipped = joined[: max_len - 1].rstrip(" \n|·:：,，")
    return f"{clipped}…"


def strip_html(raw_html: str) -> str:
    if not raw_html:
        return ""
    ext = _HTMLTextExtractor()
    ext.feed(raw_html)
    ext.close()
    return _WS_COLLAPSE_RE.sub(" ", "".join(ext.chunks)).strip()
