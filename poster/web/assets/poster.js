/* Poster PWA Client — Zero-XSS Markdown, Live Cards SSE In-Place Patch, Web Push & Visual API Builder */
(function () {
  'use strict';

  const state = {
    vapidPublicKey: '',
    channels: [],
    devices: [],
    keys: [],
    unread: 0,
    settings: { vapid_subject: '', critical_bark_url: '' },
    authRequired: false,

    // Inbox state
    messages: [],
    totalMessages: 0,
    page: 1,
    pageSize: 25,
    channel: '',
    thread: '',
    tag: '',
    query: '',
    unreadOnly: false,
    starredOnly: false,
    threadView: false,

    // Live cards
    liveCards: [],
    activeDetailId: 0,

    // Builder
    codeTab: 'curl',

    // Push
    swReg: null,
    pushSub: null,

    // SSE
    sse: null,
    sseRetryMs: 1200,
    sseTimer: null,
    swListenerBound: false,
    builderInitialized: false,
    searchTimer: null,

    // Channel switch instant cache & request dedup
    msgCache: new Map(),
    allMessagesCache: [],
    msgAbort: null,
    msgReqSeq: 0,
    loadingMore: false,
    hasMore: false,
    threadGroups: [],
    lastSyncAt: 0,

    // Multi-image zoomable lightbox state
    lb: { items: [], index: 0, scale: 1, tx: 0, ty: 0 },
  };

  const $ = (id) => document.getElementById(id);

  // ---------- Utilities ----------
  function toast(msg, type = 'info') {
    if (window.AUI && typeof window.AUI.showToast === 'function') {
      window.AUI.showToast(msg, { type });
    }
  }

  function copyStr(text, label) {
    if (!text) return;
    if (window.AUI && typeof window.AUI.copyText === 'function') {
      window.AUI.copyText(text, label || '已复制到剪贴板');
      return;
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text)
        .then(() => toast(label || '已复制', 'success'))
        .catch(() => toast('自动复制失败，请手动点击复制按钮', 'warning'));
    }
  }

  function fmtRelTime(ts) {
    if (!ts) return '';
    const diff = Math.max(0, Math.floor(Date.now() / 1000 - ts));
    if (diff < 15) return '刚刚';
    if (diff < 60) return `${diff}秒前`;
    if (diff < 3600) return `${Math.floor(diff / 60)}分钟前`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}小时前`;
    const d = new Date(ts * 1000);
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const dd = String(d.getDate()).padStart(2, '0');
    const hh = String(d.getHours()).padStart(2, '0');
    const mi = String(d.getMinutes()).padStart(2, '0');
    return `${mm}-${dd} ${hh}:${mi}`;
  }

  function fmtDateTime(ts) {
    if (!ts) return '';
    const d = new Date(ts * 1000);
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function channelById(cid) {
    return state.channels.find((c) => c.id === cid) || { id: cid || 'default', name: cid || '综合', icon: '📌', color: 'accent' };
  }

  // ---------- Pure, dependency-free helpers (also exercised by node:test) ----------
  // 稳定序列化：对象键排序后递归，保证同一逻辑数据在不同键序下得到同一字符串。
  function stableStringify(value) {
    if (value === null || typeof value !== 'object') return JSON.stringify(value === undefined ? null : value);
    if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`).join(',')}}`;
  }

  // 同步纯 JS 哈希（FNV-1a 变体 + xorshift 扩散），不依赖 crypto.subtle / 第三方库。
  function fnvHashHex(str) {
    const s = String(str == null ? '' : str);
    let h1 = 0x811c9dc5;
    let h2 = 0x9e3779b9;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ (c + (h1 >>> 13)), 0x85ebca6b) >>> 0;
    }
    let x = (h1 ^ h2) >>> 0 || 0x6d2b79f5;
    let out = '';
    // 16 字节 -> 32 个 hex 字符，与服务端 idem-<sha256[:32]> 同形。
    for (let i = 0; i < 16; i++) {
      x ^= x << 13; x >>>= 0;
      x ^= x >>> 17;
      x ^= x << 5; x >>>= 0;
      out += (x & 0xff).toString(16).padStart(2, '0');
    }
    return out;
  }

  // H1 客户端契约镜像：从 source + 规范化 payload 生成稳定的 idem-<hex> 幂等键。
  // 与服务端「对 Idempotency-Key 取 sha256 摘要」同构——绝不把原始输入写进业务。
  function deriveIdempotencyCardKey(source, payload) {
    const canonical = stableStringify(payload == null ? {} : payload);
    return `idem-${fnvHashHex(`${String(source || '')}\n${canonical}`).slice(0, 32)}`;
  }

  // URL 白名单（纯函数）：仅 http/https，默认拦截本机/私网字面量；opts.base 让
  // Node 测试无需 window 也能解析相对 URL，opts.allowPrivate=true 放行私网。
  function safeHttpUrl(raw, opts) {
    const s = String(raw == null ? '' : raw).trim();
    if (!s) return '';
    const base = (opts && opts.base) || 'https://poster.invalid';
    let u;
    try { u = new URL(s, base); } catch (_) { return ''; }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
    const h = (u.hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
    if (!h) return '';
    if (!(opts && opts.allowPrivate)) {
      if (h === 'localhost' || h === '::1' || h === '0.0.0.0' || h === '::' ||
          h.endsWith('.local') || h.endsWith('.internal')) return '';
      if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^169\.254\./.test(h)) return '';
      const m = h.match(/^172\.(\d+)\./);
      if (m && Number(m[1]) >= 16 && Number(m[1]) <= 31) return '';
    }
    return u.href;
  }

  function safeUrl(raw) {
    return safeHttpUrl(raw, {
      base: (typeof window !== 'undefined' && window.location) ? window.location.origin : undefined,
      allowPrivate: true,
    });
  }

  // Stable, non-secret browser identifier used by the device-registration contract.
  // It lets the server recognise the same browser when a push subscription is
  // re-bound (e.g. a new APNs/Web Push token), without ever acting as a key.
  const DEVICE_ID_KEY = 'poster_device_id_v1';

  function randomHex(bytesLen) {
    const bytes = new Uint8Array(bytesLen);
    if (window.crypto && typeof window.crypto.getRandomValues === 'function') {
      window.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
    }
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function getOrCreateDeviceId() {
    let id = '';
    try { id = localStorage.getItem(DEVICE_ID_KEY) || ''; } catch (_) {}
    if (!/^[0-9a-f]{16,64}$/i.test(id)) {
      id = randomHex(16);
      try { localStorage.setItem(DEVICE_ID_KEY, id); } catch (_) {}
    }
    return id;
  }

  const _precachedMedia = new Set();

  function setImgSrc(img, url) {
    if (!img || !url) return;
    try {
      const u = new URL(url, window.location.origin);
      if (u.origin !== window.location.origin) {
        img.referrerPolicy = 'no-referrer';
      }
      if (u.pathname.startsWith('/media/')) {
        img.addEventListener(
          'error',
          () => {
            img.hidden = true;
          },
          { once: true }
        );
      }
    } catch (_) {}
    img.src = url;
  }

  function precacheLocalMedia(msgs) {
    const list = Array.isArray(msgs) ? msgs : [msgs];
    const urls = [];
    for (const m of list) {
      if (!m || typeof m !== 'object') continue;
      const candidates = [m.image, ...(Array.isArray(m.images) ? m.images : [])];
      for (const blk of m.blocks || []) {
        if (blk && blk.type === 'gallery') {
          for (const it of blk.items || blk.images || []) {
            candidates.push(typeof it === 'string' ? it : (it && (it.url || it.src)));
          }
        }
      }
      for (const raw of candidates) {
        if (typeof raw === 'string' && raw.startsWith('/media/') && !_precachedMedia.has(raw)) {
          _precachedMedia.add(raw);
          urls.push(raw);
        }
      }
    }
    if (!urls.length) return;
    const swCtrl = navigator.serviceWorker && navigator.serviceWorker.controller;
    if (swCtrl) {
      swCtrl.postMessage({ type: 'CACHE_MEDIA', urls });
    } else if (typeof window.caches !== 'undefined') {
      window.caches
        .open('poster-media-v1')
        .then((cache) =>
          Promise.all(
            urls.map((u) =>
              cache.match(u).then((hit) => {
                if (hit) return null;
                return fetch(u, { credentials: 'same-origin' })
                  .then((r) => (r && r.ok && r.status === 200 ? cache.put(u, r) : null))
                  .catch(() => null);
              })
            )
          )
        )
        .catch(() => {});
    }
  }

  function applyLightboxTransform() {
    const lbImg = $('lightbox-img');
    if (!lbImg) return;
    const { scale, tx, ty } = state.lb;
    lbImg.style.transform = scale > 1.01 ? `translate3d(${tx}px, ${ty}px, 0) scale(${scale})` : '';
    lbImg.style.cursor = scale > 1.01 ? 'grab' : 'zoom-in';
  }

  function renderLightboxSlide() {
    const lbImg = $('lightbox-img');
    const prevBtn = $('lightbox-prev');
    const nextBtn = $('lightbox-next');
    const capEl = $('lightbox-caption');
    const items = state.lb.items || [];
    if (!lbImg || !items.length) return;
    const idx = ((state.lb.index % items.length) + items.length) % items.length;
    state.lb.index = idx;
    state.lb.scale = 1;
    state.lb.tx = 0;
    state.lb.ty = 0;
    applyLightboxTransform();

    const cur = items[idx];
    lbImg.removeAttribute('src');
    lbImg.src = cur.url;
    lbImg.alt = cur.caption || '大图预览';

    if (prevBtn) prevBtn.hidden = items.length <= 1;
    if (nextBtn) nextBtn.hidden = items.length <= 1;
    if (capEl) {
      const prefix = items.length > 1 ? `${idx + 1} / ${items.length}` : '';
      const text = [prefix, cur.caption || ''].filter(Boolean).join(' · ');
      capEl.textContent = text;
      capEl.hidden = !text;
    }
  }

  function stepLightbox(delta) {
    if ((state.lb.items || []).length <= 1) return;
    state.lb.index += delta;
    renderLightboxSlide();
  }

  function openImageLightbox(url, customItems) {
    const su = safeUrl(url);
    if (!su) return;
    let items = Array.isArray(customItems) && customItems.length ? customItems : null;
    if (!items) {
      const detailBody = $('detail-body');
      const detailModal = $('msg-detail-modal');
      if (detailBody && detailModal && detailModal.classList.contains('active')) {
        const collected = [];
        detailBody.querySelectorAll('img').forEach((im) => {
          if (im.classList.contains('detail-avatar')) return;
          const u = safeUrl(im.getAttribute('src') || im.src);
          if (!u || collected.some((x) => x.url === u)) return;
          const fig = im.closest('figure');
          const figCap = fig ? fig.querySelector('figcaption')?.textContent || '' : '';
          collected.push({ url: u, caption: (figCap || im.alt || '').trim() });
        });
        if (collected.some((x) => x.url === su)) items = collected;
      }
    }
    if (!items || !items.length) {
      items = [{ url: su, caption: '' }];
    }
    const startIdx = Math.max(0, items.findIndex((x) => x.url === su));
    state.lb.items = items;
    state.lb.index = startIdx;
    renderLightboxSlide();
    if (window.AUI && typeof window.AUI.openModal === 'function') {
      window.AUI.openModal('lightbox-modal');
    }
  }

  function enhanceCodeBlocks(container) {
    if (!container) return;
    container.querySelectorAll('pre').forEach((pre) => {
      if (pre.dataset.copyEnhanced) return;
      pre.dataset.copyEnhanced = '1';
      pre.classList.add('code-block-pre');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'code-copy-btn';
      btn.textContent = '复制';
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const codeEl = pre.querySelector('code');
        const txt = (codeEl ? codeEl.textContent : pre.textContent) || '';
        copyStr(txt, '代码已复制');
        btn.textContent = '已复制 ✓';
        setTimeout(() => { btn.textContent = '复制'; }, 1400);
      });
      pre.appendChild(btn);
    });
  }

  async function apiFetch(url, opts = {}) {
    const headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});
    if (opts.body && typeof opts.body === 'object' && !(opts.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const resp = await fetch(url, Object.assign({ credentials: 'same-origin' }, opts, { headers }));
    if (resp.status === 401) {
      openLoginModal();
      throw new Error('请先登录');
    }
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.message || data.error || `请求失败 (${resp.status})`);
    }
    return data;
  }

  function syncAppBadge(count) {
    state.unread = Math.max(0, Number(count) || 0);
    const hPill = $('header-unread-pill');
    const dBadge = $('dock-unread-badge');
    if (hPill) {
      hPill.textContent = `${state.unread} 未读`;
      hPill.hidden = state.unread <= 0;
    }
    if (dBadge) {
      dBadge.textContent = state.unread > 99 ? '99+' : String(state.unread);
      dBadge.hidden = state.unread <= 0;
    }
    try {
      if (typeof navigator.setAppBadge === 'function') {
        if (state.unread > 0) navigator.setAppBadge(state.unread).catch(() => {});
        else navigator.clearAppBadge().catch(() => {});
      } else if (state.swReg && state.swReg.active) {
        state.swReg.active.postMessage({ type: 'SET_BADGE', count: state.unread });
      }
    } catch (_) {}
  }

  // ---------- Safe Pure-DOM Markdown & Rich HTML Renderer (Zero XSS) ----------
  function appendInlineMd(parent, text) {
    const tokenRe = /(!\[([^\]]*)\]\(((?:https?:\/\/|\/media\/)[^\s()]+(?:\([^\s()]*\)[^\s()]*)*)\)|`[^`]+`|\*\*[^*]+\*\*|~~[^~]+~~|\*[^*]+\*|\[([^\]]+)\]\((https?:\/\/[^\s()]+(?:\([^\s()]*\)[^\s()]*)*)\)|(https?:\/\/[^\s<]+))/g;
    let last = 0;
    let m;
    while ((m = tokenRe.exec(text)) !== null) {
      if (m.index > last) {
        parent.appendChild(document.createTextNode(text.slice(last, m.index)));
      }
      const tok = m[0];
      if (m[3]) {
        const imgUrl = safeUrl(m[3]);
        if (imgUrl) {
          const img = document.createElement('img');
          img.className = 'md-inline-img';
          setImgSrc(img, imgUrl);
          img.alt = m[2] || '';
          img.loading = 'lazy';
          img.addEventListener('click', () => openImageLightbox(imgUrl));
          parent.appendChild(img);
        }
      } else if (tok.startsWith('`') && tok.endsWith('`')) {
        const code = document.createElement('code');
        code.textContent = tok.slice(1, -1);
        parent.appendChild(code);
      } else if (tok.startsWith('**') && tok.endsWith('**')) {
        const strong = document.createElement('strong');
        strong.textContent = tok.slice(2, -2);
        parent.appendChild(strong);
      } else if (tok.startsWith('~~') && tok.endsWith('~~')) {
        const del = document.createElement('del');
        del.textContent = tok.slice(2, -2);
        parent.appendChild(del);
      } else if (tok.startsWith('*') && tok.endsWith('*')) {
        const em = document.createElement('em');
        em.textContent = tok.slice(1, -1);
        parent.appendChild(em);
      } else if (m[4] && m[5]) {
        const a = document.createElement('a');
        a.href = m[5];
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.textContent = m[4];
        parent.appendChild(a);
      } else if (m[6]) {
        const a = document.createElement('a');
        a.href = m[6];
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.textContent = m[6];
        parent.appendChild(a);
      }
      last = tokenRe.lastIndex;
    }
    if (last < text.length) {
      parent.appendChild(document.createTextNode(text.slice(last)));
    }
  }

  function _splitTableRow(line) {
    let s = line.trim();
    if (s.startsWith('|')) s = s.slice(1);
    if (s.endsWith('|')) s = s.slice(0, -1);
    return s.split('|').map((c) => c.trim());
  }

  function renderMarkdownInto(container, markdown) {
    container.textContent = '';
    const src = String(markdown || '').replace(/\r\n/g, '\n');
    if (!src.trim()) return;

    const lines = src.split('\n');
    let i = 0;
    const isTableSep = (ln) => /^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$/.test(ln || '');
    const isStandaloneImg = (ln) => /^\s*!\[([^\]]*)\]\(((?:https?:\/\/|\/media\/)[^\s()]+)\)\s*$/.exec(ln || '');

    while (i < lines.length) {
      const line = lines[i];
      if (!line.trim()) {
        i++;
        continue;
      }
      // Fenced code block
      if (line.trim().startsWith('```')) {
        const buf = [];
        i++;
        while (i < lines.length && !lines[i].trim().startsWith('```')) {
          buf.push(lines[i]);
          i++;
        }
        i++;
        const pre = document.createElement('pre');
        const code = document.createElement('code');
        code.textContent = buf.join('\n');
        pre.appendChild(code);
        container.appendChild(pre);
        continue;
      }
      // Horizontal rule
      if (/^\s*(?:[-*_]\s*){3,}$/.test(line)) {
        const hr = document.createElement('hr');
        hr.className = 'md-hr';
        container.appendChild(hr);
        i++;
        continue;
      }
      // Standalone figure image: ![caption](url)
      const figMatch = isStandaloneImg(line);
      if (figMatch) {
        const imgUrl = safeUrl(figMatch[2]);
        if (imgUrl) {
          const fig = document.createElement('figure');
          fig.className = 'md-figure';
          const img = document.createElement('img');
          setImgSrc(img, imgUrl);
          img.alt = figMatch[1] || '';
          img.loading = 'lazy';
          img.addEventListener('click', () => openImageLightbox(imgUrl));
          fig.appendChild(img);
          if (figMatch[1] && figMatch[1].trim()) {
            const cap = document.createElement('figcaption');
            cap.textContent = figMatch[1].trim();
            fig.appendChild(cap);
          }
          container.appendChild(fig);
        }
        i++;
        continue;
      }
      // GFM Table
      if (line.includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1])) {
        const headers = _splitTableRow(line);
        i += 2;
        const wrap = document.createElement('div');
        wrap.className = 'md-table-wrap';
        const tbl = document.createElement('table');
        tbl.className = 'md-table';
        const thead = document.createElement('thead');
        const hrTr = document.createElement('tr');
        headers.forEach((hTxt) => {
          const th = document.createElement('th');
          appendInlineMd(th, hTxt);
          hrTr.appendChild(th);
        });
        thead.appendChild(hrTr);
        tbl.appendChild(thead);
        const tbody = document.createElement('tbody');
        while (i < lines.length && lines[i].trim() && lines[i].includes('|')) {
          const cells = _splitTableRow(lines[i]);
          const tr = document.createElement('tr');
          for (let ci = 0; ci < headers.length; ci++) {
            const td = document.createElement('td');
            appendInlineMd(td, cells[ci] || '');
            tr.appendChild(td);
          }
          tbody.appendChild(tr);
          i++;
        }
        tbl.appendChild(tbody);
        wrap.appendChild(tbl);
        container.appendChild(wrap);
        continue;
      }
      // Headings
      const hm = line.match(/^(#{1,4})\s+(.+)$/);
      if (hm) {
        const h = document.createElement(`h${hm[1].length}`);
        appendInlineMd(h, hm[2]);
        container.appendChild(h);
        i++;
        continue;
      }
      // Blockquote
      if (line.trim().startsWith('>')) {
        const bq = document.createElement('blockquote');
        const qLines = [];
        while (i < lines.length && lines[i].trim().startsWith('>')) {
          qLines.push(lines[i].trim().replace(/^>\s?/, ''));
          i++;
        }
        qLines.forEach((ql, idx) => {
          if (idx > 0) bq.appendChild(document.createElement('br'));
          appendInlineMd(bq, ql);
        });
        container.appendChild(bq);
        continue;
      }
      // Unordered list (incl. task checkboxes)
      if (/^\s*[-*•]\s+/.test(line)) {
        const ul = document.createElement('ul');
        while (i < lines.length && /^\s*[-*•]\s+/.test(lines[i])) {
          const li = document.createElement('li');
          const rawItem = lines[i].replace(/^\s*[-*•]\s+/, '');
          const chk = rawItem.match(/^\[(x|X| )\]\s+(.*)$/);
          if (chk) {
            li.className = 'md-task-item';
            const mark = document.createElement('span');
            mark.className = 'md-task-box' + (chk[1] !== ' ' ? ' checked' : '');
            mark.textContent = chk[1] !== ' ' ? '✓' : '';
            li.appendChild(mark);
            const span = document.createElement('span');
            appendInlineMd(span, chk[2]);
            li.appendChild(span);
          } else {
            appendInlineMd(li, rawItem);
          }
          ul.appendChild(li);
          i++;
        }
        container.appendChild(ul);
        continue;
      }
      // Ordered list
      if (/^\s*\d+\.\s+/.test(line)) {
        const ol = document.createElement('ol');
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          const li = document.createElement('li');
          appendInlineMd(li, lines[i].replace(/^\s*\d+\.\s+/, ''));
          ol.appendChild(li);
          i++;
        }
        container.appendChild(ol);
        continue;
      }
      // Paragraph
      const pLines = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !lines[i].trim().startsWith('```') &&
        !lines[i].trim().startsWith('>') &&
        !/^\s*(?:[-*_]\s*){3,}$/.test(lines[i]) &&
        !isStandaloneImg(lines[i]) &&
        !(lines[i].includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1])) &&
        !/^#{1,4}\s+/.test(lines[i]) &&
        !/^\s*[-*•]\s+/.test(lines[i]) &&
        !/^\s*\d+\.\s+/.test(lines[i])
      ) {
        pLines.push(lines[i]);
        i++;
      }
      const p = document.createElement('p');
      pLines.forEach((pl, idx) => {
        if (idx > 0) p.appendChild(document.createElement('br'));
        appendInlineMd(p, pl);
      });
      container.appendChild(p);
    }
    enhanceCodeBlocks(container);
  }

  const SAFE_HTML_TAGS = new Set([
    'section', 'article', 'div', 'header', 'footer', 'main', 'aside', 'nav',
    'figure', 'figcaption', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
    'p', 'span', 'strong', 'b', 'em', 'i', 'u', 's', 'del', 'ins', 'mark',
    'small', 'sub', 'sup', 'br', 'hr', 'wbr', 'blockquote', 'q', 'cite',
    'ul', 'ol', 'li', 'dl', 'dt', 'dd',
    'table', 'caption', 'thead', 'tbody', 'tfoot', 'tr', 'th', 'td', 'colgroup', 'col',
    'a', 'img', 'code', 'pre', 'kbd', 'samp', 'details', 'summary', 'time',
  ]);
  const SAFE_HTML_CSS_PROPS = new Set([
    'display', 'flex', 'flex-direction', 'flex-wrap', 'flex-grow', 'flex-shrink', 'flex-basis',
    'grid-template-columns', 'grid-template-rows', 'grid-column', 'grid-row', 'grid-auto-flow',
    'gap', 'row-gap', 'column-gap', 'align-items', 'align-self', 'align-content',
    'justify-content', 'justify-items', 'justify-self', 'place-items', 'place-content',
    'padding', 'padding-top', 'padding-right', 'padding-bottom', 'padding-left',
    'margin', 'margin-top', 'margin-right', 'margin-bottom', 'margin-left',
    'border', 'border-top', 'border-right', 'border-bottom', 'border-left',
    'border-width', 'border-style', 'border-color', 'border-radius',
    'border-collapse', 'border-spacing', 'outline',
    'color', 'background', 'background-color', 'background-image',
    'font-size', 'font-weight', 'font-style', 'font-family', 'line-height', 'letter-spacing',
    'text-align', 'text-decoration', 'text-transform', 'text-indent', 'text-overflow',
    'white-space', 'word-break', 'overflow-wrap', 'overflow', 'overflow-x', 'overflow-y',
    'width', 'min-width', 'max-width', 'height', 'min-height', 'max-height',
    'aspect-ratio', 'object-fit', 'object-position', 'opacity', 'box-shadow',
    'vertical-align', 'list-style', 'list-style-type', 'box-sizing',
  ]);
  const DANGEROUS_STYLE_RE = /(?:url\s*\(|expression\s*\(|javascript\s*:|vbscript\s*:|@import|behavior\s*:)/i;

  function sanitizeClientStyle(styleStr) {
    if (!styleStr) return '';
    const out = [];
    String(styleStr).split(';').forEach((part) => {
      const idx = part.indexOf(':');
      if (idx === -1) return;
      const prop = part.slice(0, idx).trim().toLowerCase();
      const val = part.slice(idx + 1).trim();
      if (!prop || !val || !SAFE_HTML_CSS_PROPS.has(prop)) return;
      if (val.length > 200 || DANGEROUS_STYLE_RE.test(val)) return;
      out.push(`${prop}:${val}`);
    });
    return out.slice(0, 32).join(';');
  }

  function cloneSafeHtmlNode(node) {
    if (node.nodeType === Node.TEXT_NODE) {
      return document.createTextNode(node.nodeValue || '');
    }
    if (node.nodeType !== Node.ELEMENT_NODE) return null;
    const tag = node.tagName.toLowerCase();
    if (!SAFE_HTML_TAGS.has(tag)) {
      if (tag === 'script' || tag === 'style' || tag === 'iframe' || tag === 'object' || tag === 'embed' || tag === 'svg') {
        return null;
      }
      const frag = document.createDocumentFragment();
      Array.from(node.childNodes).forEach((ch) => {
        const c = cloneSafeHtmlNode(ch);
        if (c) frag.appendChild(c);
      });
      return frag;
    }
    const el = document.createElement(tag);
    for (const attr of Array.from(node.attributes)) {
      const k = attr.name.toLowerCase();
      const v = attr.value || '';
      if (k.startsWith('on')) continue;
      if (k === 'style') {
        const st = sanitizeClientStyle(v);
        if (st) el.setAttribute('style', st);
      } else if (k === 'href' && tag === 'a') {
        if (v.trim().toLowerCase().startsWith('mailto:')) {
          el.setAttribute('href', v.trim());
        } else {
          const su = safeUrl(v);
          if (su) el.setAttribute('href', su);
        }
      } else if (k === 'src' && tag === 'img') {
        const su = safeUrl(v);
        if (su) el.setAttribute('src', su);
      } else if (['alt', 'title', 'dir', 'lang', 'align'].includes(k)) {
        el.setAttribute(k, v.slice(0, 300));
      } else if (['width', 'height', 'colspan', 'rowspan'].includes(k) && /^\d{1,4}%?$/.test(v.trim())) {
        el.setAttribute(k, v.trim());
      } else if (k === 'open' && tag === 'details') {
        el.setAttribute('open', '');
      }
    }
    if (tag === 'a') {
      el.setAttribute('target', '_blank');
      el.setAttribute('rel', 'noopener noreferrer');
    } else if (tag === 'img') {
      el.loading = 'lazy';
      const srcVal = el.getAttribute('src');
      if (srcVal) {
        el.style.cursor = 'zoom-in';
        el.addEventListener('click', () => openImageLightbox(srcVal));
      }
    }
    Array.from(node.childNodes).forEach((ch) => {
      const c = cloneSafeHtmlNode(ch);
      if (c) el.appendChild(c);
    });
    return el;
  }

  function renderSafeInlineHtmlInto(container, htmlStr) {
    container.textContent = '';
    if (!htmlStr) return;
    try {
      const doc = new DOMParser().parseFromString(String(htmlStr), 'text/html');
      Array.from(doc.body.childNodes).forEach((ch) => {
        const safeNode = cloneSafeHtmlNode(ch);
        if (safeNode) container.appendChild(safeNode);
      });
      enhanceCodeBlocks(container);
    } catch (_) {
      container.textContent = String(htmlStr);
    }
  }

  // M1: 沙箱 HTML 采用完全受限的空 sandbox —— 无 allow-scripts、无 allow-popups、
  // 无 allow-same-origin、无 postMessage 桥。脚本能力被彻底移除，因此不再依赖
  // nonce/CSP 继承来隔离脚本，也不会留下可覆盖点击的桥接脚本。高度改为固定值 +
  // iframe 内部滚动（见 .rich-html-frame），不再动态撑高。
  function buildSandboxHtmlNode(htmlStr) {
    const wrap = document.createElement('div');
    wrap.className = 'rich-html-sandbox-wrap';
    const iframe = document.createElement('iframe');
    iframe.className = 'rich-html-frame';
    // 空字符串 = 启用全部沙箱限制：唯一(不透明)来源、禁脚本、禁弹窗、禁表单、
    // 禁顶层导航。任何 allow-* 都不授予。
    iframe.setAttribute('sandbox', '');
    iframe.setAttribute('referrerpolicy', 'no-referrer');
    iframe.setAttribute('loading', 'lazy');
    // 固定高度下由 iframe 自身滚动内容（脚本被禁用，无法再 postMessage 撑高）。
    iframe.setAttribute('scrolling', 'yes');

    const rootStyle = getComputedStyle(document.documentElement);
    const textCol = rootStyle.getPropertyValue('--text').trim() || '#111827';
    const secCol = rootStyle.getPropertyValue('--text-sec').trim() || '#6b7280';
    const accentCol = rootStyle.getPropertyValue('--accent').trim() || '#007aff';
    const borderCol = rootStyle.getPropertyValue('--border-subtle').trim() || 'rgba(128,128,128,0.2)';
    const bgCol = rootStyle.getPropertyValue('--card').trim() || 'transparent';

    // 内层 CSP 不放行任何脚本（无 nonce / 无 script-src）；default-src 'none'
    // 已阻断脚本、连接、嵌套等，仅按需放行图片与内联样式。
    const csp = "default-src 'none'; img-src https: http: data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';";
    const docHtml = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="${csp}"><style>*,*::before,*::after{box-sizing:border-box}html,body{margin:0;padding:0;background:transparent;color:${textCol};font-family:-apple-system,BlinkMacSystemFont,'SF Pro Text','PingFang SC',sans-serif;font-size:14.5px;line-height:1.65;word-break:break-word}img{max-width:100%;height:auto;border-radius:10px;display:block}a{color:${accentCol};text-decoration:none}table{width:100%;border-collapse:collapse}th,td{border:1px solid ${borderCol};padding:6px 8px;text-align:left}blockquote{margin:8px 0;padding:6px 12px;border-left:3px solid ${accentCol};color:${secCol}}hr{border:none;border-top:1px solid ${borderCol};margin:12px 0}:root{--text:${textCol};--text-sec:${secCol};--accent:${accentCol};--border:${borderCol};--card:${bgCol}}</style></head><body>${String(htmlStr || '')}</body></html>`;
    iframe.srcdoc = docHtml;
    wrap.appendChild(iframe);
    return wrap;
  }

  // ---------- Zero-Dependency SVG Sparkline Builder ----------
  function buildSparklineSvg(points, tone) {
    if (!Array.isArray(points) || points.length < 2) return null;
    const w = 120;
    const h = 26;
    const pad = 2;
    const min = Math.min(...points);
    const max = Math.max(...points);
    const span = max - min || 1;
    const coords = points.map((v, idx) => {
      const x = pad + (idx / (points.length - 1)) * (w - pad * 2);
      const y = h - pad - ((v - min) / span) * (h - pad * 2);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    const toneColorMap = {
      success: 'var(--success)',
      danger: 'var(--danger)',
      warning: 'var(--warning)',
      indigo: 'var(--indigo)',
      purple: 'var(--purple)',
      teal: 'var(--teal)',
      pink: 'var(--pink)',
      accent: 'var(--accent)',
    };
    const stroke = toneColorMap[tone] || 'var(--accent)';
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
    svg.setAttribute('class', 'sparkline-svg');
    svg.setAttribute('preserveAspectRatio', 'none');

    const area = document.createElementNS(ns, 'polyline');
    area.setAttribute('fill', 'none');
    area.setAttribute('stroke', stroke);
    area.setAttribute('stroke-width', '2');
    area.setAttribute('stroke-linecap', 'round');
    area.setAttribute('stroke-linejoin', 'round');
    area.setAttribute('points', coords.join(' '));
    svg.appendChild(area);
    return svg;
  }

  // ---------- Structured Block Renderer (shared by Live Cards & Detail Sheet) ----------
  function buildMetricsGrid(items, historyMap, changedKeys) {
    const grid = document.createElement('div');
    grid.className = 'metrics-grid';
    (items || []).forEach((it) => {
      const mkey = String(it.key || it.label || '');
      const tile = document.createElement('div');
      tile.className = 'metric-tile';
      tile.dataset.metricKey = mkey;

      if (changedKeys && changedKeys.includes(mkey)) {
        const dStr = String(it.delta || '');
        if (dStr.startsWith('+')) tile.classList.add('flash-up');
        else if (dStr.startsWith('-')) tile.classList.add('flash-down');
        else tile.classList.add('flash-neutral');
      }

      const lbl = document.createElement('div');
      lbl.className = 'metric-label';
      lbl.textContent = it.label || mkey;
      tile.appendChild(lbl);

      const vrow = document.createElement('div');
      vrow.className = 'metric-val-row';
      const val = document.createElement('span');
      val.className = 'metric-val';
      val.textContent = it.value !== undefined ? String(it.value) : '--';
      vrow.appendChild(val);
      if (it.unit) {
        const unit = document.createElement('span');
        unit.className = 'metric-unit';
        unit.textContent = it.unit;
        vrow.appendChild(unit);
      }
      tile.appendChild(vrow);

      if (it.delta) {
        const delta = document.createElement('span');
        delta.className = `metric-delta tone-${it.tone || 'accent'}`;
        delta.textContent = it.delta;
        tile.appendChild(delta);
      }

      const pts = historyMap && historyMap[mkey];
      const spark = buildSparklineSvg(pts, it.tone || 'accent');
      if (spark) tile.appendChild(spark);

      grid.appendChild(tile);
    });
    return grid;
  }

  function buildBlockNode(blk, historyMap, changedKeys, compact = false) {
    if (!blk || !blk.type) return null;
    if (blk.type === 'metrics' && Array.isArray(blk.items) && blk.items.length) {
      return buildMetricsGrid(blk.items, historyMap, changedKeys);
    }
    if (blk.type === 'progress') {
      const wrap = document.createElement('div');
      wrap.className = 'progress-block';
      const head = document.createElement('div');
      head.className = 'progress-head';
      const l = document.createElement('span');
      l.textContent = blk.label || '进度';
      const pct = Math.max(0, Math.min(100, Number(blk.percent) || 0));
      const r = document.createElement('span');
      r.className = 'tabular';
      r.textContent = blk.status ? `${blk.status} · ${pct}%` : `${pct}%`;
      head.append(l, r);
      const track = document.createElement('div');
      track.className = 'progress-track';
      const fill = document.createElement('div');
      fill.className = `progress-fill tone-${blk.tone || 'accent'}`;
      fill.style.width = `${pct}%`;
      track.appendChild(fill);
      wrap.append(head, track);
      return wrap;
    }
    if (blk.type === 'bilingual') {
      const wrap = document.createElement('div');
      wrap.className = 'bilingual-block';
      if (blk.translation) {
        const zh = document.createElement('div');
        zh.className = 'bilingual-zh';
        zh.textContent = blk.translation;
        wrap.appendChild(zh);
      }
      if (blk.original) {
        const orig = document.createElement('div');
        orig.className = 'bilingual-orig';
        orig.textContent = blk.original;
        wrap.appendChild(orig);
      }
      return wrap;
    }
    if (blk.type === 'timeline' && Array.isArray(blk.items) && blk.items.length) {
      const wrap = document.createElement('div');
      wrap.className = 'timeline-block';
      const list = compact ? blk.items.slice(0, 3) : blk.items;
      list.forEach((it) => {
        const row = document.createElement('div');
        row.className = 'timeline-item' + (it.tone ? ` tone-${it.tone}` : '');
        if (it.time) {
          const t = document.createElement('span');
          t.className = 'timeline-time';
          t.textContent = it.time;
          row.appendChild(t);
        }
        if (it.title && it.text) {
          const st = document.createElement('strong');
          st.className = 'timeline-title';
          st.textContent = it.title;
          const txt = document.createElement('span');
          txt.textContent = ` · ${it.text}`;
          row.append(st, txt);
        } else {
          const txt = document.createElement('span');
          txt.textContent = it.text || it.title || '';
          row.appendChild(txt);
        }
        wrap.appendChild(row);
      });
      return wrap;
    }
    if (blk.type === 'markdown' && blk.text) {
      const box = document.createElement('div');
      box.className = 'md-body';
      renderMarkdownInto(box, blk.text);
      return box;
    }
    if (blk.type === 'gallery') {
      const rawItems = Array.isArray(blk.items) && blk.items.length
        ? blk.items
        : (Array.isArray(blk.images) ? blk.images.map((u) => (typeof u === 'string' ? { url: u } : u)) : []);
      const valid = rawItems
        .map((it) => ({ url: safeUrl(it && (it.url || it.src)), caption: (it && it.caption) || '' }))
        .filter((it) => it.url);
      if (!valid.length) return null;
      const layout = blk.layout || (valid.length === 1 ? 'hero' : 'grid');
      const wrap = document.createElement('div');
      wrap.className = `gallery-block layout-${layout}`;
      valid.forEach((it) => {
        const fig = document.createElement('figure');
        fig.className = 'gallery-figure';
        const img = document.createElement('img');
        img.className = 'gallery-block-img';
        setImgSrc(img, it.url);
        img.alt = it.caption || '';
        img.loading = 'lazy';
        img.addEventListener('click', () => openImageLightbox(it.url));
        fig.appendChild(img);
        if (it.caption) {
          const cap = document.createElement('figcaption');
          cap.className = 'gallery-caption';
          cap.textContent = it.caption;
          fig.appendChild(cap);
        }
        wrap.appendChild(fig);
      });
      return wrap;
    }
    if (blk.type === 'html' && blk.html) {
      if (blk.mode === 'sandbox') {
        return buildSandboxHtmlNode(blk.html);
      }
      const box = document.createElement('div');
      box.className = 'rich-html-scope';
      renderSafeInlineHtmlInto(box, blk.html);
      return box;
    }
    return null;
  }

  // ---------- Render Channels Bar & Channel Management ----------
  function isImageIcon(val) {
    return Boolean(val && /^(https?:\/\/|\/media\/)/i.test(String(val).trim()));
  }

  function channelDisplayPath(ch) {
    if (!ch) return '综合';
    if (ch.parent_id) {
      const parent = state.channels.find((c) => c.id === ch.parent_id);
      if (parent) return `${parent.name} / ${ch.name}`;
    }
    return ch.name || ch.id || '综合';
  }

  function buildChannelIconNode(icon, imgClass, fallbackEmoji = '📌') {
    const raw = String(icon || '').trim();
    if (isImageIcon(raw)) {
      const url = safeUrl(raw);
      if (url) {
        const img = document.createElement('img');
        img.className = imgClass || 'ch-ico-img';
        img.alt = '';
        img.loading = 'lazy';
        setImgSrc(img, url);
        img.addEventListener(
          'error',
          () => {
            const fb = document.createElement('span');
            fb.textContent = fallbackEmoji;
            img.replaceWith(fb);
          },
          { once: true }
        );
        return img;
      }
    }
    const span = document.createElement('span');
    span.textContent = raw || fallbackEmoji;
    return span;
  }

  function isChannelShownInInbox(channelId) {
    if (!channelId) return true;
    const ch = state.channels.find((c) => c.id === channelId);
    return !ch || (ch.show_in_inbox !== 0 && ch.show_in_inbox !== false);
  }

  function renderChannelCapsules() {
    const bar = $('inbox-channels');
    const subBar = $('inbox-subchannels');
    if (!bar) return;
    if (state.channel && !isChannelShownInInbox(state.channel)) {
      state.channel = '';
    }
    bar.textContent = '';

    const activeCh = state.channel ? state.channels.find((c) => c.id === state.channel) : null;
    const activeParentId = activeCh ? (activeCh.parent_id || activeCh.id) : '';

    const makeCap = (id, icon, label, unreadCount, isActive) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'ch-capsule' + (isActive ? ' active' : '');
      btn.setAttribute('role', 'tab');
      btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
      if (icon) {
        btn.appendChild(buildChannelIconNode(icon, 'ch-ico-img', '📌'));
      }
      const txt = document.createElement('span');
      txt.textContent = label;
      btn.appendChild(txt);
      if (unreadCount > 0) {
        const c = document.createElement('span');
        c.className = 'ch-cnt';
        c.textContent = unreadCount > 99 ? '99+' : String(unreadCount);
        btn.appendChild(c);
      }
      btn.addEventListener('click', () => {
        state.channel = id;
        state.page = 1;
        renderChannelCapsules();
        loadMessages();
      });
      return btn;
    };

    bar.appendChild(makeCap('', '✨', '全部', state.unread, state.channel === ''));
    const topLevelIds = new Set(state.channels.filter((c) => !c.parent_id).map((c) => c.id));
    state.channels.forEach((ch) => {
      if (ch.show_in_inbox === 0 || ch.show_in_inbox === false) return;
      if (ch.parent_id && topLevelIds.has(ch.parent_id)) return;
      const isSelected = state.channel === ch.id || (activeCh && activeCh.parent_id === ch.id);
      bar.appendChild(makeCap(ch.id, ch.icon, ch.name, ch.unread || 0, Boolean(isSelected)));
    });

    if (subBar) {
      subBar.textContent = '';
      const subChannels = activeParentId
        ? state.channels.filter((c) => c.parent_id === activeParentId && c.show_in_inbox !== 0 && c.show_in_inbox !== false)
        : [];
      if (activeParentId && subChannels.length > 0) {
        const parentCh = state.channels.find((c) => c.id === activeParentId);
        subBar.hidden = false;
        subBar.appendChild(
          makeCap(
            activeParentId,
            '',
            'ALL',
            parentCh?.unread || 0,
            state.channel === activeParentId
          )
        );
        subChannels.forEach((sub) => {
          subBar.appendChild(makeCap(sub.id, sub.icon, sub.name, sub.unread || 0, state.channel === sub.id));
        });
      } else {
        subBar.hidden = true;
      }
    }
  }

  function populateChannelSelects() {
    const bCh = $('b-channel');
    const kScope = $('key-scope-select');
    if (bCh) {
      const prev = bCh.value || 'default';
      bCh.textContent = '';
      state.channels.forEach((ch) => {
        const opt = document.createElement('option');
        opt.value = ch.id;
        const icoTxt = isImageIcon(ch.icon) ? '🖼️' : (ch.icon || '');
        opt.textContent = `${icoTxt ? icoTxt + ' ' : ''}${channelDisplayPath(ch)} (${ch.id})`;
        bCh.appendChild(opt);
      });
      bCh.value = state.channels.some((c) => c.id === prev) ? prev : (state.channels[0]?.id || 'default');
    }
    if (kScope) {
      const prev = kScope.value || '';
      kScope.textContent = '';
      const allOpt = document.createElement('option');
      allOpt.value = '';
      allOpt.textContent = '全频道通用';
      kScope.appendChild(allOpt);
      state.channels.forEach((ch) => {
        const opt = document.createElement('option');
        opt.value = ch.id;
        opt.textContent = `仅限 ${channelDisplayPath(ch)}`;
        kScope.appendChild(opt);
      });
      kScope.value = prev;
    }
  }

  const expandedChannelParents = new Set();

  function renderChannelsPage() {
    const grid = $('channels-grid');
    const badge = $('channels-count-badge');
    if (badge) badge.textContent = `${state.channels.length} 个频道`;
    if (!grid) return;
    grid.textContent = '';

    const childrenByParent = new Map();
    const topLevel = [];
    const topIds = new Set();
    state.channels.forEach((ch) => {
      if (!ch.parent_id) {
        topLevel.push(ch);
        topIds.add(ch.id);
      }
    });
    state.channels.forEach((ch) => {
      if (ch.parent_id && topIds.has(ch.parent_id)) {
        if (!childrenByParent.has(ch.parent_id)) childrenByParent.set(ch.parent_id, []);
        childrenByParent.get(ch.parent_id).push(ch);
      } else if (ch.parent_id) {
        topLevel.push(ch);
      }
    });

    const openChannel = (ch) => {
      const hiddenInInbox = ch.show_in_inbox === 0 || ch.show_in_inbox === false;
      if (!hiddenInInbox) {
        state.channel = ch.id;
        state.page = 1;
        renderChannelCapsules();
        window.AUI.switchPage('p-inbox', '收件箱');
        loadMessages();
      } else if ((ch.live_cards || 0) > 0) {
        window.AUI.switchPage('p-cards', '实时卡');
      }
    };

    const deleteChannelItem = async (ch, kidsCount) => {
      const confirmMsg = kidsCount > 0
        ? `删除频道「${ch.name}」？历史消息将归入「综合」，其下 ${kidsCount} 个子分类将自动提升为顶级分类。`
        : `删除频道「${ch.name}」？频道下的历史消息将自动归入「综合」频道。`;
      const ok = window.AUI && window.AUI.confirm
        ? await window.AUI.confirm(confirmMsg, { title: '确认删除频道', confirmText: '删除', danger: true })
        : window.confirm(confirmMsg);
      if (!ok) return;
      try {
        await apiFetch(`/api/app/channels/${encodeURIComponent(ch.id)}`, { method: 'DELETE' });
        toast('频道已删除', 'success');
        await refreshBootstrap();
      } catch (err) {
        toast(err.message, 'error');
      }
    };

    const buildRow = (ch, isSub, kids) => {
      const hasKids = !isSub && kids.length > 0;
      const isExpanded = hasKids && expandedChannelParents.has(ch.id);
      const hiddenInInbox = ch.show_in_inbox === 0 || ch.show_in_inbox === false;

      const row = document.createElement('div');
      row.className = 'channel-row' + (isSub ? ' is-subchannel' : '') + (hasKids ? ' has-children' : '');

      const idBox = document.createElement('div');
      idBox.className = 'channel-card-id';
      const ico = document.createElement('div');
      ico.className = 'channel-ico' + (isSub ? ' sm' : '');
      ico.appendChild(buildChannelIconNode(ch.icon, 'channel-ico-img', '📌'));

      const nameWrap = document.createElement('div');
      nameWrap.className = 'channel-row-meta';
      const titleLine = document.createElement('div');
      titleLine.className = 'channel-row-title';
      const nameEl = document.createElement('span');
      nameEl.style.fontWeight = '700';
      nameEl.textContent = ch.name;
      titleLine.appendChild(nameEl);

      if (hasKids) {
        const expPill = document.createElement('span');
        expPill.className = 'channel-sub-toggle';
        expPill.textContent = `${kids.length} 子类 ${isExpanded ? '▾' : '▸'}`;
        titleLine.appendChild(expPill);
      }

      const subLine = document.createElement('div');
      subLine.className = 'muted-hint mono channel-row-sub';
      let statText = `${ch.id} · 消息 ${ch.total || 0}`;
      if (ch.live_cards > 0) statText += ` · 实时卡 ${ch.live_cards}`;
      if (ch.quiet_start && ch.quiet_end) statText += ` · 🌙 ${ch.quiet_start}-${ch.quiet_end}`;
      if (ch.retention_days > 0) statText += ` · 留存${ch.retention_days}天`;
      subLine.textContent = statText;
      nameWrap.append(titleLine, subLine);
      idBox.append(ico, nameWrap);

      const right = document.createElement('div');
      right.className = 'channel-row-right';

      const unreadTag = document.createElement('span');
      if (hiddenInInbox) {
        unreadTag.className = 'tag neutral';
        unreadTag.textContent = '已隐藏';
      } else {
        unreadTag.className = `tag ${ch.unread > 0 ? (ch.color || 'accent') : 'neutral'} tabular`;
        unreadTag.textContent = ch.unread > 0 ? `${ch.unread} 未读` : '已读完';
      }
      right.appendChild(unreadTag);

      const acts = document.createElement('div');
      acts.className = 'channel-row-actions';
      acts.addEventListener('click', (e) => e.stopPropagation());

      if (!isSub) {
        const addSubBtn = document.createElement('button');
        addSubBtn.type = 'button';
        addSubBtn.className = 'pill-btn sm';
        addSubBtn.textContent = '+ 子类';
        addSubBtn.addEventListener('click', () => openChannelModal(null, ch.id));
        acts.appendChild(addSubBtn);
      }
      const editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.className = 'pill-btn sm';
      editBtn.textContent = '编辑';
      editBtn.addEventListener('click', () => openChannelModal(ch));
      acts.appendChild(editBtn);

      if (ch.id !== 'default') {
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'pill-btn sm danger-soft';
        delBtn.textContent = '删除';
        delBtn.addEventListener('click', () => deleteChannelItem(ch, kids.length));
        acts.appendChild(delBtn);
      }
      right.appendChild(acts);
      row.append(idBox, right);

      row.addEventListener('click', () => {
        if (hasKids) {
          if (expandedChannelParents.has(ch.id)) expandedChannelParents.delete(ch.id);
          else expandedChannelParents.add(ch.id);
          renderChannelsPage();
        } else {
          openChannel(ch);
        }
      });

      return row;
    };

    topLevel.forEach((ch) => {
      const kids = childrenByParent.get(ch.id) || [];
      const group = document.createElement('div');
      group.className = 'channel-group-card';
      group.appendChild(buildRow(ch, false, kids));

      if (kids.length > 0 && expandedChannelParents.has(ch.id)) {
        const subList = document.createElement('div');
        subList.className = 'channel-sublist';
        kids.forEach((sub) => {
          subList.appendChild(buildRow(sub, true, []));
        });
        const foot = document.createElement('div');
        foot.className = 'channel-sublist-foot';
        const hiddenInInbox = ch.show_in_inbox === 0 || ch.show_in_inbox === false;
        if (!hiddenInInbox) {
          const viewAllBtn = document.createElement('button');
          viewAllBtn.type = 'button';
          viewAllBtn.className = 'link-btn';
          viewAllBtn.textContent = `查看全部「${ch.name}」消息 ›`;
          viewAllBtn.addEventListener('click', () => openChannel(ch));
          foot.appendChild(viewAllBtn);
        }
        subList.appendChild(foot);
        group.appendChild(subList);
      }
      grid.appendChild(group);
    });
  }

  // ---------- Render Pinned Live Strip & Live Cards Page ----------
  function renderInboxLiveStrip() {
    const wrap = $('inbox-live-wrap');
    const strip = $('inbox-live-strip');
    if (!wrap || !strip) return;
    const pinnedCards = state.liveCards.filter((c) => c.pinned || c.kind === 'live_card').slice(0, 8);
    wrap.hidden = pinnedCards.length === 0;
    strip.textContent = '';
    pinnedCards.forEach((card) => {
      const el = document.createElement('div');
      el.className = 'live-mini-card';
      el.dataset.cardKey = card.card_key || '';
      el.addEventListener('click', () => openMessageDetail(card.id));

      const head = document.createElement('div');
      head.className = 'live-mini-head';
      const t = document.createElement('div');
      t.className = 'live-mini-title';
      t.textContent = card.title || card.card_key;
      const b = document.createElement('span');
      b.className = 'live-dot-badge tabular';
      b.textContent = `● v${card.revision || 1}`;
      head.append(t, b);
      el.appendChild(head);

      const mBlk = (card.blocks || []).find((x) => x.type === 'metrics' && Array.isArray(x.items));
      if (mBlk && mBlk.items.length) {
        const row = document.createElement('div');
        row.className = 'live-mini-metrics';
        mBlk.items.slice(0, 2).forEach((it) => {
          const kv = document.createElement('div');
          kv.className = 'mini-kv';
          const l = document.createElement('div');
          l.className = 'mini-kv-label';
          l.textContent = it.label || it.key;
          const v = document.createElement('div');
          v.className = 'mini-kv-val';
          v.textContent = `${it.value}${it.unit || ''}`;
          kv.append(l, v);
          row.appendChild(kv);
        });
        el.appendChild(row);
      } else {
        const s = document.createElement('div');
        s.className = 'muted-hint';
        s.textContent = card.summary || '点击查看详情';
        el.appendChild(s);
      }
      strip.appendChild(el);
    });
  }

  function _cardBlockSig(blocks) {
    return (blocks || []).map((b) => {
      if (b.type === 'metrics') return `metrics:${(b.items || []).map((i) => i.key || i.label).join(',')}`;
      if (b.type === 'html') return `html:${b.mode || 'inline'}:${(b.html || '').length}`;
      return b.type || '';
    }).join('|');
  }

  function patchLiveCardInPlace(existingEl, card, changedKeys) {
    if (!existingEl || !card) return false;
    if (existingEl.dataset.blockSig !== _cardBlockSig(card.blocks)) return false;

    const titleEl = existingEl.querySelector('.live-card-title');
    if (titleEl) titleEl.textContent = card.title || card.card_key;
    const badgeEl = existingEl.querySelector('.live-dot-badge');
    if (badgeEl) badgeEl.textContent = `● LIVE v${card.revision || 1}`;
    const footMeta = existingEl.querySelector('.live-card-footer > span');
    if (footMeta) footMeta.textContent = `${card.footer ? card.footer + ' · ' : ''}更新于 ${fmtRelTime(card.updated_at)}`;

    const historyMap = card.history || {};
    (card.blocks || []).forEach((blk) => {
      if (blk.type === 'metrics' && Array.isArray(blk.items)) {
        blk.items.forEach((it) => {
          const mkey = String(it.key || it.label || '');
          const tile = existingEl.querySelector(`.metric-tile[data-metric-key="${CSS.escape(mkey)}"]`);
          if (!tile) return;
          const valEl = tile.querySelector('.metric-val');
          if (valEl) valEl.textContent = it.value !== undefined ? String(it.value) : '--';
          const unitEl = tile.querySelector('.metric-unit');
          if (unitEl && it.unit) unitEl.textContent = it.unit;

          let deltaEl = tile.querySelector('.metric-delta');
          if (it.delta) {
            if (!deltaEl) {
              deltaEl = document.createElement('span');
              const sp = tile.querySelector('.sparkline-svg');
              if (sp) tile.insertBefore(deltaEl, sp);
              else tile.appendChild(deltaEl);
            }
            deltaEl.className = `metric-delta tone-${it.tone || 'accent'}`;
            deltaEl.textContent = it.delta;
          } else if (deltaEl) {
            deltaEl.remove();
          }

          const pts = historyMap[mkey];
          const freshSpark = buildSparklineSvg(pts, it.tone || 'accent');
          const oldSpark = tile.querySelector('.sparkline-svg');
          if (freshSpark && oldSpark) oldSpark.replaceWith(freshSpark);
          else if (freshSpark) tile.appendChild(freshSpark);

          if (changedKeys && changedKeys.includes(mkey)) {
            tile.classList.remove('flash-up', 'flash-down', 'flash-neutral');
            void tile.offsetWidth;
            const dStr = String(it.delta || '');
            tile.classList.add(dStr.startsWith('+') ? 'flash-up' : (dStr.startsWith('-') ? 'flash-down' : 'flash-neutral'));
          }
        });
      } else if (blk.type === 'progress') {
        const pWrap = existingEl.querySelector('.progress-block');
        if (pWrap) {
          const pct = Math.max(0, Math.min(100, Number(blk.percent) || 0));
          const spans = pWrap.querySelectorAll('.progress-head > span');
          if (spans[0]) spans[0].textContent = blk.label || '进度';
          if (spans[1]) spans[1].textContent = blk.status ? `${blk.status} · ${pct}%` : `${pct}%`;
          const fill = pWrap.querySelector('.progress-fill');
          if (fill) {
            fill.className = `progress-fill tone-${blk.tone || 'accent'}`;
            fill.style.width = `${pct}%`;
          }
        }
      } else if (blk.type === 'timeline') {
        const oldTl = existingEl.querySelector('.timeline-block');
        const newTl = buildBlockNode(blk, historyMap, null, true);
        if (oldTl && newTl) oldTl.replaceWith(newTl);
      }
    });

    if (changedKeys && changedKeys.length) {
      existingEl.classList.add('card-flashed');
      setTimeout(() => existingEl.classList.remove('card-flashed'), 1200);
    }
    return true;
  }

  function buildLiveCardElement(card, changedKeys) {
    const el = document.createElement('article');
    el.className = 'live-card' + (changedKeys && changedKeys.length ? ' card-flashed' : '');
    el.dataset.cardKey = card.card_key || '';
    el.dataset.msgId = String(card.id);
    el.dataset.blockSig = _cardBlockSig(card.blocks);

    const ch = channelById(card.channel);
    const header = document.createElement('div');
    header.className = 'live-card-header';
    const left = document.createElement('div');
    left.style.minWidth = '0';
    const title = document.createElement('h3');
    title.className = 'live-card-title';
    title.textContent = card.title || card.card_key;
    left.appendChild(title);
    if (card.subtitle) {
      const sub = document.createElement('div');
      sub.className = 'live-card-sub';
      sub.textContent = card.subtitle;
      left.appendChild(sub);
    }

    const right = document.createElement('div');
    right.style.display = 'flex';
    right.style.flexDirection = 'column';
    right.style.alignItems = 'flex-end';
    right.style.gap = '4px';
    const liveBadge = document.createElement('span');
    liveBadge.className = 'live-dot-badge tabular';
    liveBadge.textContent = `● LIVE v${card.revision || 1}`;
    const chBadge = document.createElement('span');
    chBadge.className = `tag ${ch.color || 'accent'}`;
    chBadge.textContent = `${ch.icon || ''} ${ch.name}`;
    right.append(liveBadge, chBadge);
    header.append(left, right);
    el.appendChild(header);

    (card.blocks || []).forEach((blk) => {
      const node = buildBlockNode(blk, card.history || {}, changedKeys, true);
      if (node) el.appendChild(node);
    });

    if ((!card.blocks || card.blocks.length === 0) && card.summary) {
      const sum = document.createElement('div');
      sum.className = 'msg-summary';
      sum.textContent = card.summary;
      el.appendChild(sum);
    }

    const foot = document.createElement('div');
    foot.className = 'live-card-footer';
    const leftMeta = document.createElement('span');
    leftMeta.className = 'tabular';
    leftMeta.textContent = `${card.footer ? card.footer + ' · ' : ''}更新于 ${fmtRelTime(card.updated_at)}`;

    const btnRow = document.createElement('div');
    btnRow.style.display = 'flex';
    btnRow.style.gap = '6px';
    const detailBtn = document.createElement('button');
    detailBtn.type = 'button';
    detailBtn.className = 'pill-btn sm';
    detailBtn.textContent = '详情';
    detailBtn.addEventListener('click', () => openMessageDetail(card.id));

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'pill-btn sm danger-soft';
    delBtn.textContent = '删除';
    delBtn.addEventListener('click', async () => {
      try {
        await apiFetch(`/api/app/messages/${card.id}`, { method: 'DELETE' });
        toast('实时卡片已删除', 'success');
      } catch (err) {
        toast(err.message, 'error');
      }
    });
    btnRow.append(detailBtn, delBtn);
    foot.append(leftMeta, btnRow);
    el.appendChild(foot);

    if (changedKeys && changedKeys.length) {
      setTimeout(() => el.classList.remove('card-flashed'), 1200);
    }
    return el;
  }

  function renderLiveCardsPage(patchedKey, changedKeys) {
    const grid = $('cards-grid');
    const empty = $('cards-empty');
    const badge = $('cards-count-badge');
    const demoPatchBtn = $('btn-demo-patch');
    if (badge) badge.textContent = `${state.liveCards.length} 张卡片`;
    if (demoPatchBtn) demoPatchBtn.hidden = state.liveCards.length === 0;
    if (!grid || !empty) return;

    renderInboxLiveStrip();

    if (state.liveCards.length === 0) {
      grid.textContent = '';
      empty.hidden = false;
      return;
    }
    empty.hidden = true;

    // Zero-flicker in-place DOM update when patching a single live card
    if (patchedKey) {
      const targetCard = state.liveCards.find((c) => c.card_key === patchedKey);
      const existingEl = grid.querySelector(`.live-card[data-card-key="${CSS.escape(patchedKey)}"]`);
      if (targetCard && existingEl) {
        if (!patchLiveCardInPlace(existingEl, targetCard, changedKeys || [])) {
          existingEl.replaceWith(buildLiveCardElement(targetCard, changedKeys || []));
        }
        return;
      }
    }

    grid.textContent = '';
    state.liveCards.forEach((card) => {
      const ck = card.card_key === patchedKey ? changedKeys : null;
      grid.appendChild(buildLiveCardElement(card, ck));
    });
  }

  // ---------- Render Inbox Messages / Thread Aggregation ----------
  function renderActiveFilterBar() {
    const bar = $('inbox-active-filter');
    const txt = $('inbox-active-filter-text');
    if (!bar || !txt) return;
    const parts = [];
    if (state.thread) parts.push(`话题：#${state.thread}`);
    if (state.tag) parts.push(`标签：${state.tag}`);
    if (parts.length) {
      txt.textContent = `当前筛选 · ${parts.join(' / ')}`;
      bar.hidden = false;
    } else {
      bar.hidden = true;
    }
  }

  let _inboxObserver = null;

  function attachCardSwipeGestures(wrapper, card, bgLeft, bgRight, msg) {
    let startX = 0;
    let startY = 0;
    let dx = 0;
    let tracking = false;
    let lockedAxis = '';

    card.addEventListener('touchstart', (e) => {
      if (e.touches.length !== 1) return;
      startX = e.touches[0].clientX;
      startY = e.touches[0].clientY;
      dx = 0;
      tracking = true;
      lockedAxis = '';
      card.style.transition = 'none';
    }, { passive: true });

    card.addEventListener('touchmove', (e) => {
      if (!tracking || e.touches.length !== 1) return;
      const curX = e.touches[0].clientX;
      const curY = e.touches[0].clientY;
      const deltaX = curX - startX;
      const deltaY = curY - startY;

      if (!lockedAxis) {
        if (Math.abs(deltaY) > 10 && Math.abs(deltaY) >= Math.abs(deltaX)) {
          tracking = false;
          return;
        }
        if (Math.abs(deltaX) > 12 && Math.abs(deltaX) > Math.abs(deltaY) * 1.25) {
          lockedAxis = 'x';
        } else {
          return;
        }
      }
      if (lockedAxis === 'x') {
        if (e.cancelable) e.preventDefault();
        dx = Math.max(-136, Math.min(148, deltaX * 0.86));
        card.style.transform = `translate3d(${dx}px, 0, 0)`;
        if (dx > 0) {
          bgLeft.style.opacity = String(Math.min(1, dx / 68));
          bgRight.style.opacity = '0';
          bgLeft.textContent = dx > 112
            ? (msg.starred ? '☆ 取消收藏' : '★ 收藏消息')
            : (msg.is_read ? '标为未读' : '✓ 标为已读');
          bgLeft.classList.toggle('star-mode', dx > 112);
        } else if (dx < 0) {
          bgRight.style.opacity = String(Math.min(1, Math.abs(dx) / 76));
          bgLeft.style.opacity = '0';
        }
      }
    }, { passive: false });

    const finishSwipe = async () => {
      if (!tracking) return;
      tracking = false;
      const finalDx = dx;
      dx = 0;
      card.style.transition = 'transform 0.22s cubic-bezier(0.22, 1, 0.36, 1)';
      card.style.transform = '';
      bgLeft.style.opacity = '0';
      bgRight.style.opacity = '0';
      if (lockedAxis !== 'x') return;

      try {
        if (finalDx > 112) {
          if (navigator.vibrate) navigator.vibrate(10);
          const res = await apiFetch(`/api/app/messages/${msg.id}/star`, { method: 'POST', body: {} });
          if (res && res.message) updateLocalMessage(res.message);
          toast(res?.message?.starred ? '已加入收藏' : '已取消收藏', 'success');
        } else if (finalDx > 64 && msg.kind === 'message') {
          if (navigator.vibrate) navigator.vibrate(8);
          const act = msg.is_read ? 'unread' : 'read';
          const res = await apiFetch(`/api/app/messages/${msg.id}/${act}`, { method: 'POST', body: {} });
          if (res && typeof res.unread === 'number') syncAppBadge(res.unread);
          if (res && res.message) updateLocalMessage(res.message);
        } else if (finalDx < -86) {
          if (navigator.vibrate) navigator.vibrate(14);
          wrapper.style.opacity = '0.4';
          await apiFetch(`/api/app/messages/${msg.id}`, { method: 'DELETE' });
          toast('消息已删除', 'success');
        }
      } catch (err) {
        wrapper.style.opacity = '';
        toast(err.message, 'error');
      }
    };

    card.addEventListener('touchend', finishSwipe, { passive: true });
    card.addEventListener('touchcancel', finishSwipe, { passive: true });
  }

  function buildMessageCard(msg) {
    precacheLocalMedia(msg);
    const wrap = document.createElement('div');
    wrap.className = 'msg-swipe-wrap';
    wrap.dataset.msgId = String(msg.id);

    const bgLeft = document.createElement('div');
    bgLeft.className = 'msg-swipe-bg left';
    bgLeft.textContent = msg.is_read ? '标为未读' : '✓ 标为已读';

    const bgRight = document.createElement('div');
    bgRight.className = 'msg-swipe-bg right';
    bgRight.textContent = '删除';

    const card = document.createElement('article');
    card.className = 'msg-card' + (!msg.is_read && msg.kind === 'message' ? ' unread' : '');
    card.dataset.msgId = String(msg.id);
    card.addEventListener('click', () => openMessageDetail(msg.id));

    const ch = channelById(msg.channel);
    const top = document.createElement('div');
    top.className = 'msg-card-top';

    const left = document.createElement('div');
    left.className = 'msg-head-left';

    const iconUrl = safeUrl(msg.icon) || (isImageIcon(ch.icon) ? safeUrl(ch.icon) : '');
    if (iconUrl) {
      const img = document.createElement('img');
      img.className = 'msg-avatar';
      setImgSrc(img, iconUrl);
      img.alt = '';
      img.loading = 'lazy';
      left.appendChild(img);
    } else {
      const av = document.createElement('div');
      av.className = 'msg-avatar';
      av.textContent = ch.icon || '📬';
      left.appendChild(av);
    }

    const titleWrap = document.createElement('div');
    titleWrap.className = 'msg-title-wrap';
    const titleRow = document.createElement('div');
    titleRow.className = 'msg-title-row';
    if (!msg.is_read && msg.kind === 'message') {
      const dot = document.createElement('span');
      dot.className = 'unread-dot';
      titleRow.appendChild(dot);
    }
    const titleEl = document.createElement('div');
    titleEl.className = 'msg-title';
    titleEl.textContent = msg.title || ch.name || '新消息';
    titleRow.appendChild(titleEl);
    titleWrap.appendChild(titleRow);

    if (msg.subtitle) {
      const sub = document.createElement('div');
      sub.className = 'msg-subtitle';
      sub.textContent = msg.subtitle;
      titleWrap.appendChild(sub);
    }
    left.appendChild(titleWrap);

    const right = document.createElement('div');
    right.className = 'msg-meta-right';
    const timeEl = document.createElement('span');
    timeEl.className = 'msg-time';
    timeEl.textContent = fmtRelTime(msg.updated_at || msg.created_at);
    right.appendChild(timeEl);

    if (msg.kind === 'live_card') {
      const liveTag = document.createElement('span');
      liveTag.className = 'live-dot-badge tabular';
      liveTag.textContent = `● v${msg.revision || 1}`;
      right.appendChild(liveTag);
    } else if (msg.level === 'critical') {
      const cTag = document.createElement('span');
      cTag.className = 'tag danger';
      cTag.textContent = '紧急';
      right.appendChild(cTag);
    } else if (msg.level === 'timeSensitive') {
      const tTag = document.createElement('span');
      tTag.className = 'tag warning';
      tTag.textContent = '高优';
      right.appendChild(tTag);
    }

    top.append(left, right);
    card.appendChild(top);

    // Inline preview of metrics / progress / summary
    const mBlk = (msg.blocks || []).find((b) => b.type === 'metrics' && Array.isArray(b.items) && b.items.length);
    if (mBlk) {
      const mWrap = document.createElement('div');
      mWrap.style.marginTop = '10px';
      mWrap.appendChild(buildMetricsGrid(mBlk.items.slice(0, 3), msg.history || {}, null));
      card.appendChild(mWrap);
    } else if (msg.summary || msg.body) {
      const sum = document.createElement('div');
      sum.className = 'msg-summary';
      sum.textContent = msg.summary || msg.body.slice(0, 180);
      card.appendChild(sum);
    }

    const pBlk = (msg.blocks || []).find((b) => b.type === 'progress');
    if (pBlk) {
      const pNode = buildBlockNode(pBlk, null, null, true);
      if (pNode) {
        pNode.style.marginTop = '8px';
        card.appendChild(pNode);
      }
    }

    const imgUrl = safeUrl(msg.image);
    if (imgUrl) {
      const thumb = document.createElement('img');
      thumb.className = 'msg-thumb';
      setImgSrc(thumb, imgUrl);
      thumb.alt = '';
      thumb.loading = 'lazy';
      card.appendChild(thumb);
    }

    // Bottom pills row
    const foot = document.createElement('div');
    foot.className = 'msg-foot-row';
    const pills = document.createElement('div');
    pills.className = 'msg-pills';

    const chTag = document.createElement('span');
    chTag.className = `tag ${ch.color || 'accent'}`;
    chTag.textContent = channelDisplayPath(ch);
    pills.appendChild(chTag);

    if (msg.pinned) {
      const pinTag = document.createElement('span');
      pinTag.className = 'tag indigo';
      pinTag.textContent = '置顶';
      pills.appendChild(pinTag);
    }
    if (msg.starred) {
      const starTag = document.createElement('span');
      starTag.className = 'tag warning';
      starTag.textContent = '★';
      pills.appendChild(starTag);
    }
    const normPillKey = (v) => String(v || '').trim().replace(/^#+/, '').toLowerCase();
    const seenPillKeys = new Set();
    const addSeenKey = (v) => {
      const k = normPillKey(v);
      if (k) seenPillKeys.add(k);
    };
    addSeenKey(ch.name);
    addSeenKey(ch.id);
    if (ch.id && ch.id.includes('.')) addSeenKey(ch.id.split('.').pop());
    if (ch.parent_id) {
      const parentCh = state.channels.find((c) => c.id === ch.parent_id);
      if (parentCh) addSeenKey(parentCh.name);
    }

    if (msg.thread && !seenPillKeys.has(normPillKey(msg.thread))) {
      addSeenKey(msg.thread);
      const thBtn = document.createElement('button');
      thBtn.type = 'button';
      thBtn.className = 'chip-btn';
      thBtn.textContent = `#${msg.thread}`;
      thBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        state.thread = msg.thread;
        state.page = 1;
        loadMessages();
      });
      pills.appendChild(thBtn);
    }
    const dedupTags = [];
    for (const tg of msg.tags || []) {
      const key = normPillKey(tg);
      if (!key || seenPillKeys.has(key)) continue;
      seenPillKeys.add(key);
      dedupTags.push(tg);
      if (dedupTags.length >= 3) break;
    }
    dedupTags.forEach((tg) => {
      const tBtn = document.createElement('button');
      tBtn.type = 'button';
      tBtn.className = 'chip-btn';
      tBtn.textContent = tg;
      tBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        state.tag = tg;
        state.page = 1;
        loadMessages();
      });
      pills.appendChild(tBtn);
    });

    foot.appendChild(pills);

    if (msg.copy) {
      const cpBtn = document.createElement('button');
      cpBtn.type = 'button';
      cpBtn.className = 'chip-btn copy-chip mono';
      cpBtn.textContent = `复制 ${msg.copy.length > 16 ? msg.copy.slice(0, 16) + '…' : msg.copy}`;
      cpBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        copyStr(msg.copy, '已复制内容');
      });
      foot.appendChild(cpBtn);
    }

    card.appendChild(foot);
    wrap.append(bgLeft, bgRight, card);
    attachCardSwipeGestures(wrap, card, bgLeft, bgRight, msg);
    return wrap;
  }

  function buildThreadGroupCard(grp) {
    const latest = grp.latest || {};
    const unreadCnt = grp.unread || 0;
    const ch = channelById(grp.channel || latest.channel);
    const card = document.createElement('article');
    card.className = 'thread-card' + (unreadCnt > 0 ? ' unread' : '');
    card.addEventListener('click', () => {
      state.thread = grp.thread;
      state.channel = grp.channel || latest.channel || '';
      state.page = 1;
      renderChannelCapsules();
      loadMessages();
    });
    const top = document.createElement('div');
    top.className = 'msg-card-top';
    const left = document.createElement('div');
    const t = document.createElement('div');
    t.className = 'msg-title';
    t.textContent = `🧵 ${grp.thread}`;
    const sub = document.createElement('div');
    sub.className = 'msg-subtitle';
    sub.textContent = `${ch.icon || ''} ${ch.name} · 最新：${latest.title || latest.summary || ''}`;
    left.append(t, sub);
    const right = document.createElement('div');
    right.className = 'msg-meta-right';
    const tm = document.createElement('span');
    tm.className = 'msg-time';
    tm.textContent = fmtRelTime(grp.updated_at || latest.updated_at);
    const cntTag = document.createElement('span');
    cntTag.className = `tag ${unreadCnt > 0 ? 'accent' : 'neutral'} tabular`;
    cntTag.textContent = unreadCnt > 0 ? `${grp.count} 条 · ${unreadCnt} 未读` : `${grp.count} 条`;
    right.append(tm, cntTag);
    top.append(left, right);
    card.appendChild(top);
    if (latest.summary) {
      const sum = document.createElement('div');
      sum.className = 'msg-summary';
      sum.textContent = latest.summary;
      card.appendChild(sum);
    }
    return card;
  }

  // Keyed DOM diff: unchanged cards keep their nodes (and their listeners),
  // only changed/new items are built. New nodes are batched in a fragment.
  let _inboxNodes = new Map();

  // M3: 用 JSON.stringify 编码，避免字段内含 "|" 时的键碰撞；并纳入所有参与
  // 渲染的字段，任何内容变化都会改变 key -> 重建节点（连带刷新事件闭包），
  // 从根上消除复用旧节点导致的陈旧闭包问题。
  function inboxItemKey(item, isThreadMode) {
    if (isThreadMode && item && item.is_thread) {
      const l = item.latest || {};
      return JSON.stringify([
        't', item.channel || '', item.thread || '', item.count || 0, item.unread || 0,
        item.updated_at || 0, l.id || '', l.title || '', l.summary || '', l.body || '',
        l.updated_at || 0, l.is_read ? 1 : 0, l.image || '', l.blocks || [],
      ]);
    }
    const m = (isThreadMode && item && item.latest) || item || {};
    return JSON.stringify([
      'm', m.id, m.card_key || '', m.is_read ? 1 : 0, m.kind || '',
      m.starred ? 1 : 0, m.pinned ? 1 : 0, m.revision || 0,
      m.title || '', m.subtitle || '', m.summary || '', m.body || '',
      m.updated_at || 0, m.created_at || 0, m.level || '', m.channel || '',
      m.thread || '', m.copy || '', m.image || '', m.icon || '',
      m.auto_copy ? 1 : 0, m.blocks || [], m.tags || [], m.history || {},
    ]);
  }

  function renderInboxList() {
    const list = $('inbox-list');
    const empty = $('inbox-empty');
    const pag = $('inbox-pagination');
    if (!list || !empty) return;
    renderActiveFilterBar();

    const isServerThreadMode = state.threadView && !state.thread;
    const activeItems = isServerThreadMode ? state.threadGroups : state.messages;

    if (activeItems.length === 0) {
      list.textContent = '';
      _inboxNodes = new Map();
      empty.hidden = false;
      if (pag) pag.textContent = '';
      return;
    }
    empty.hidden = true;

    const available = new Map(_inboxNodes);
    const desiredNodes = [];
    const desiredKeys = [];
    for (const item of activeItems) {
      const key = inboxItemKey(item, isServerThreadMode);
      let node = available.get(key);
      if (node) {
        available.delete(key);
      } else {
        node = isServerThreadMode
          ? (item.is_thread && (item.count > 1 || item.thread)
            ? buildThreadGroupCard(item)
            : buildMessageCard(item.latest))
          : buildMessageCard(item);
      }
      desiredKeys.push(key);
      desiredNodes.push(node);
    }

    const frag = document.createDocumentFragment();
    for (const node of desiredNodes) {
      if (!node.parentNode) frag.appendChild(node);
    }
    if (frag.childNodes.length) list.appendChild(frag);
    for (let i = 0; i < desiredNodes.length; i++) {
      const want = desiredNodes[i];
      if (list.children[i] !== want) list.insertBefore(want, list.children[i] || null);
    }
    while (list.children.length > desiredNodes.length) {
      list.removeChild(list.lastChild);
    }
    _inboxNodes = new Map(desiredKeys.map((key, idx) => [key, desiredNodes[idx]]));

    if (pag) {
      pag.textContent = '';
      if (_inboxObserver) {
        _inboxObserver.disconnect();
        _inboxObserver = null;
      }
      const loadedCount = activeItems.length;
      state.hasMore = loadedCount < state.totalMessages;
      if (state.hasMore) {
        const moreWrap = document.createElement('div');
        moreWrap.className = 'infinite-more-bar';
        const moreBtn = document.createElement('button');
        moreBtn.type = 'button';
        moreBtn.className = 'pill-btn sm';
        moreBtn.textContent = state.loadingMore
          ? '正在加载更多…'
          : `已显示 ${loadedCount} / ${state.totalMessages} · 继续加载`;
        moreBtn.disabled = state.loadingMore;
        moreBtn.addEventListener('click', () => loadMoreMessages());
        moreWrap.appendChild(moreBtn);
        pag.appendChild(moreWrap);

        if (typeof IntersectionObserver === 'function') {
          _inboxObserver = new IntersectionObserver((entries) => {
            if (entries.some((e) => e.isIntersecting) && !state.loadingMore && state.hasMore) {
              loadMoreMessages();
            }
          }, { rootMargin: '240px 0px' });
          _inboxObserver.observe(moreWrap);
        }
      } else if (loadedCount > state.pageSize) {
        const endHint = document.createElement('div');
        endHint.className = 'infinite-end-hint muted-hint tabular';
        endHint.textContent = `已加载全部 ${loadedCount} 项`;
        pag.appendChild(endHint);
      }
    }
  }

  // ---------- Message Detail Sheet ----------
  async function openMessageDetail(msgId) {
    if (!msgId) return;
    const cached = state.messages.find((m) => m.id === msgId) || state.liveCards.find((c) => c.id === msgId);
    state.activeDetailId = msgId;

    if (cached) {
      renderDetailModal(cached);
      window.AUI.openModal('msg-detail-modal');
      if (cached.auto_copy && cached.copy) {
        copyStr(cached.copy, '已自动复制内容');
      }
    }

    let msg = cached;
    try {
      const fresh = await apiFetch(`/api/app/messages/${msgId}`);
      if (fresh) {
        msg = fresh;
        const changed =
          !cached ||
          Boolean(cached.lite) ||
          (fresh.body || '') !== (cached.body || '') ||
          fresh.revision !== cached.revision ||
          fresh.updated_at !== cached.updated_at ||
          fresh.is_read !== cached.is_read;
        if (!cached) {
          updateLocalMessage(fresh);
          renderDetailModal(fresh);
          window.AUI.openModal('msg-detail-modal');
          if (fresh.auto_copy && fresh.copy) {
            copyStr(fresh.copy, '已自动复制内容');
          }
        } else if (changed) {
          updateLocalMessage(fresh);
          if (state.activeDetailId === msgId) {
            const modalEl = $('msg-detail-modal');
            if (modalEl && modalEl.classList.contains('active')) {
              renderDetailModal(fresh);
            }
          }
        }
      }
    } catch (err) {
      if (!cached) {
        toast(err.message, 'error');
        return;
      }
    }

    if (msg && !msg.is_read && msg.kind === 'message') {
      try {
        const res = await apiFetch(`/api/app/messages/${msg.id}/read`, { method: 'POST', body: {} });
        if (res && typeof res.unread === 'number') syncAppBadge(res.unread);
        msg.is_read = true;
        updateLocalMessage(msg);
      } catch (_) {}
    }
  }

  function renderDetailModal(msg) {
    const ch = channelById(msg.channel);
    const iconImg = $('detail-icon-img');
    const safeIcon = safeUrl(msg.icon) || (isImageIcon(ch.icon) ? safeUrl(ch.icon) : '');
    if (iconImg) {
      if (safeIcon) {
        setImgSrc(iconImg, safeIcon);
        iconImg.hidden = false;
      } else {
        iconImg.hidden = true;
      }
    }

    const chPill = $('detail-channel-pill');
    if (chPill) {
      chPill.className = `tag ${ch.color || 'accent'}`;
      chPill.textContent = '';
      if (ch.icon) {
        chPill.appendChild(buildChannelIconNode(ch.icon, 'ch-ico-img', '📌'));
        chPill.appendChild(document.createTextNode(' '));
      }
      chPill.appendChild(document.createTextNode(channelDisplayPath(ch)));
    }

    const livePill = $('detail-live-pill');
    if (livePill) {
      livePill.hidden = msg.kind !== 'live_card';
      livePill.textContent = `● LIVE v${msg.revision || 1}`;
    }

    const timeEl = $('detail-time');
    if (timeEl) timeEl.textContent = fmtDateTime(msg.updated_at || msg.created_at);

    const titleEl = $('detail-title');
    if (titleEl) titleEl.textContent = msg.title || ch.name || '消息详情';

    const subEl = $('detail-subtitle');
    if (subEl) {
      subEl.textContent = msg.subtitle || '';
      subEl.hidden = !msg.subtitle;
    }

    const copyBar = $('detail-copy-bar');
    const copyVal = $('detail-copy-val');
    const copyBtn = $('btn-detail-copy');
    if (copyBar && copyVal && copyBtn) {
      copyBar.hidden = !msg.copy;
      copyVal.textContent = msg.copy || '';
      copyBtn.onclick = () => copyStr(msg.copy, '已复制内容');
    }

    const blocksWrap = $('detail-blocks');
    if (blocksWrap) {
      blocksWrap.textContent = '';
      (msg.blocks || []).forEach((blk) => {
        const node = buildBlockNode(blk, msg.history || {}, null, false);
        if (node) blocksWrap.appendChild(node);
      });
    }

    const mdWrap = $('detail-markdown');
    if (mdWrap) {
      const hasRichTextBlock = (msg.blocks || []).some((b) => b.type === 'bilingual' || b.type === 'markdown' || b.type === 'html');
      const fallbackBody = msg.lite && !msg.body && !hasRichTextBlock ? (msg.summary || '') : '';
      renderMarkdownInto(mdWrap, msg.body || fallbackBody);
    }

    // Bottom gallery: only render top-level images not already rendered inline by gallery blocks
    const renderedGalleryUrls = new Set();
    (msg.blocks || []).forEach((blk) => {
      if (blk.type === 'gallery') {
        const srcList = Array.isArray(blk.items) && blk.items.length ? blk.items : (blk.images || []);
        srcList.forEach((u) => {
          const su = safeUrl(typeof u === 'string' ? u : (u && (u.url || u.src)));
          if (su) renderedGalleryUrls.add(su);
        });
      }
    });
    const extraImages = [];
    (msg.images || []).forEach((u) => {
      const su = safeUrl(u);
      if (su && !renderedGalleryUrls.has(su) && !extraImages.includes(su)) extraImages.push(su);
    });
    const galWrap = $('detail-gallery');
    if (galWrap) {
      galWrap.textContent = '';
      galWrap.hidden = extraImages.length === 0;
      extraImages.forEach((u) => {
        const img = document.createElement('img');
        img.className = 'gallery-img';
        setImgSrc(img, u);
        img.alt = '';
        img.loading = 'lazy';
        img.addEventListener('click', () => openImageLightbox(u));
        galWrap.appendChild(img);
      });
    }

    // Actions row
    const actWrap = $('detail-actions');
    if (actWrap) {
      actWrap.textContent = '';
      const actions = Array.isArray(msg.actions) ? [...msg.actions] : [];
      if (msg.url && !actions.some((a) => a.type === 'open_url' && a.url === msg.url)) {
        actions.unshift({ type: 'open_url', label: '打开原文链接 ↗', url: msg.url, tone: 'accent' });
      }
      actWrap.hidden = actions.length === 0;
      actions.forEach((act) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = `pill-btn sm ${act.tone === 'accent' ? 'accent' : ''}`;
        btn.textContent = act.label;
        if (act.type === 'open_url') {
          btn.addEventListener('click', () => {
            const u = safeUrl(act.url);
            if (u) window.open(u, '_blank', 'noopener,noreferrer');
          });
        } else if (act.type === 'copy') {
          btn.addEventListener('click', () => copyStr(act.value, `已复制「${act.label}」`));
        } else if (act.type === 'webhook') {
          btn.addEventListener('click', async () => {
            btn.disabled = true;
            try {
              const res = await apiFetch('/api/app/actions/webhook', {
                method: 'POST',
                body: { url: act.url, method: act.method || 'POST' },
              });
              toast(`操作已执行 (HTTP ${res.status})`, 'success');
            } catch (err) {
              toast(err.message, 'error');
            } finally {
              btn.disabled = false;
            }
          });
        }
        actWrap.appendChild(btn);
      });
    }

    // Thread & Tags
    const tagsWrap = $('detail-tags');
    if (tagsWrap) {
      tagsWrap.textContent = '';
      const hasMeta = Boolean(msg.thread || (msg.tags && msg.tags.length));
      tagsWrap.hidden = !hasMeta;
      if (msg.thread) {
        const t = document.createElement('span');
        t.className = 'tag indigo';
        t.textContent = `#${msg.thread}`;
        tagsWrap.appendChild(t);
      }
      (msg.tags || []).forEach((tg) => {
        const s = document.createElement('span');
        s.className = 'tag neutral';
        s.textContent = tg;
        tagsWrap.appendChild(s);
      });
    }

    const footNote = $('detail-footer-note');
    if (footNote) {
      footNote.textContent = msg.footer || '';
      footNote.hidden = !msg.footer;
    }

    // Prev / Next detail navigation buttons
    const navList = state.messages.length ? state.messages : state.liveCards;
    const curPos = navList.findIndex((x) => x.id === msg.id);
    const prevBtn = $('btn-detail-prev');
    const nextBtn = $('btn-detail-next');
    if (prevBtn) {
      prevBtn.disabled = curPos <= 0;
      prevBtn.onclick = () => {
        if (curPos > 0) openMessageDetail(navList[curPos - 1].id);
      };
    }
    if (nextBtn) {
      nextBtn.disabled = curPos < 0 || curPos >= navList.length - 1;
      nextBtn.onclick = () => {
        if (curPos >= 0 && curPos < navList.length - 1) openMessageDetail(navList[curPos + 1].id);
      };
    }

    // Footer mutation buttons
    const starBtn = $('btn-detail-star');
    const pinBtn = $('btn-detail-pin');
    const unreadBtn = $('btn-detail-unread');
    const delBtn = $('btn-detail-delete');
    if (starBtn) {
      starBtn.textContent = msg.starred ? '★ 已收藏' : '☆ 收藏';
      starBtn.onclick = () => mutateDetail(msg.id, 'star');
    }
    if (pinBtn) {
      pinBtn.textContent = msg.pinned ? '取消置顶' : '置顶';
      pinBtn.onclick = () => mutateDetail(msg.id, 'pin');
    }
    if (unreadBtn) {
      unreadBtn.hidden = msg.kind === 'live_card';
      unreadBtn.textContent = msg.is_read ? '标为未读' : '标为已读';
      unreadBtn.onclick = () => mutateDetail(msg.id, msg.is_read ? 'unread' : 'read');
    }
    if (delBtn) {
      delBtn.onclick = async () => {
        try {
          await apiFetch(`/api/app/messages/${msg.id}`, { method: 'DELETE' });
          window.AUI.closeModal('msg-detail-modal');
          toast('消息已删除', 'success');
        } catch (err) {
          toast(err.message, 'error');
        }
      };
    }
  }

  async function mutateDetail(msgId, action) {
    try {
      const res = await apiFetch(`/api/app/messages/${msgId}/${action}`, { method: 'POST', body: {} });
      if (res.message) {
        updateLocalMessage(res.message);
        renderDetailModal(res.message);
      }
      if (typeof res.unread === 'number') syncAppBadge(res.unread);
      refreshChannelsQuiet();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function updateLocalMessage(msg) {
    const idx = state.messages.findIndex((m) => m.id === msg.id);
    if (idx >= 0) {
      if ((msg.revision || 0) >= (state.messages[idx].revision || 0)) {
        state.messages[idx] = msg;
        renderInboxList();
      }
    }
    const cidx = state.liveCards.findIndex((c) => c.id === msg.id);
    if (msg.kind === 'live_card') {
      if (cidx >= 0) {
        if ((msg.revision || 0) < (state.liveCards[cidx].revision || 0)) return;
        state.liveCards[cidx] = msg;
      } else {
        state.liveCards.unshift(msg);
      }
      renderLiveCardsPage(msg.card_key, null);
    }
  }

  // ---------- Settings: Web Push Subscription & Devices ----------
  function urlBase64ToUint8Array(base64String) {
    const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
    const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
    const rawData = window.atob(base64);
    const outputArray = new Uint8Array(rawData.length);
    for (let i = 0; i < rawData.length; ++i) outputArray[i] = rawData.charCodeAt(i);
    return outputArray;
  }

  function detectDeviceMeta() {
    const ua = navigator.userAgent || '';
    const isIOS = /iPhone|iPad|iPod/i.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
    const isStandalone = window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
    let name = '桌面浏览器';
    if (/iPhone/i.test(ua)) name = 'iPhone';
    else if (/iPad/i.test(ua)) name = 'iPad';
    else if (/Android/i.test(ua)) name = 'Android 手机';
    else if (/Mac OS X/i.test(ua)) name = 'Mac 浏览器';
    else if (/Windows/i.test(ua)) name = 'Windows 浏览器';
    return { isIOS, isStandalone, name, platform: isIOS ? (isStandalone ? 'iOS PWA' : 'iOS Safari') : (navigator.platform || 'Web') };
  }

  async function initServiceWorkerAndPush() {
    const meta = detectDeviceMeta();
    const guide = $('ios-install-guide');
    if (guide) guide.hidden = !(meta.isIOS && !meta.isStandalone);

    const nameInput = $('push-device-name');
    if (nameInput && !nameInput.value) nameInput.value = meta.name;

    if (!('serviceWorker' in navigator)) {
      setPushStatusUI('当前浏览器不支持 Service Worker', '请使用现代浏览器或 HTTPS 域名访问', 'neutral', '不可用', true);
      return;
    }

    try {
      state.swReg = await navigator.serviceWorker.register('/sw.js', { scope: '/' });
      if (!state.swListenerBound) {
        state.swListenerBound = true;
        navigator.serviceWorker.addEventListener('message', (ev) => {
          const d = ev.data || {};
          if (d.type === 'OPEN_MESSAGE') {
            if (d.id) {
              openMessageDetail(Number(d.id));
            } else {
              if (d.copy) copyStr(d.copy, '已复制通知内容');
              const ext = safeUrl(d.url);
              if (ext && !ext.startsWith(window.location.origin + '/')) {
                window.open(ext, '_blank', 'noopener,noreferrer');
              }
            }
          } else if (d.type === 'PUSH_RECEIVED') {
            loadMessages();
            refreshChannelsQuiet();
          }
        });
      }
    } catch (err) {
      setPushStatusUI('Service Worker 注册失败', 'Web Push 需要 HTTPS 或 localhost 安全上下文', 'warning', '需 HTTPS', true);
      return;
    }

    if (!('PushManager' in window) || !('Notification' in window)) {
      const hint = meta.isIOS && !meta.isStandalone
        ? '请先点击底部分享 →「添加到主屏幕」后再打开即可启用'
        : '当前浏览器未提供 PushManager API';
      setPushStatusUI('当前环境暂不支持原生推送', hint, 'warning', '未就绪', true);
      return;
    }

    try {
      state.pushSub = await state.swReg.pushManager.getSubscription();
      updatePushStatusFromSub();
    } catch (_) {
      setPushStatusUI('无法读取订阅状态', '请检查浏览器通知权限设置', 'warning', '异常', false);
    }
  }

  function setPushStatusUI(title, desc, tagTone, tagText, disableBtn) {
    const t = $('push-status-title');
    const d = $('push-status-desc');
    const tag = $('push-status-tag');
    const btn = $('btn-push-toggle');
    if (t) t.textContent = title;
    if (d) d.textContent = desc;
    if (tag) {
      tag.className = `tag ${tagTone}`;
      tag.textContent = tagText;
    }
    if (btn) btn.disabled = Boolean(disableBtn);
  }

  function updatePushStatusFromSub() {
    const btn = $('btn-push-toggle');
    if (state.pushSub) {
      setPushStatusUI('本机原生 Web Push 已开启', '锁屏状态可即时接收富文本通知与角标同步', 'success', '已开启', false);
      if (btn) {
        btn.textContent = '取消本机订阅';
        btn.className = 'pill-btn danger-soft';
      }
    } else if (Notification.permission === 'denied') {
      setPushStatusUI('通知权限已被系统拒绝', '请在系统设置 → 通知 中允许 Poster 发送通知', 'danger', '已拒绝', true);
    } else {
      setPushStatusUI('尚未开启本机推送', '点击右侧按钮授权，将本设备注册至 Poster 服务端', 'neutral', '未开启', false);
      if (btn) {
        btn.textContent = '开启本机推送';
        btn.className = 'pill-btn accent';
      }
    }
  }

  async function toggleWebPush() {
    if (!state.swReg) return;
    const btn = $('btn-push-toggle');
    btn.disabled = true;
    try {
      if (state.pushSub) {
        const endpoint = state.pushSub.endpoint;
        await state.pushSub.unsubscribe();
        state.pushSub = null;
        try {
          await apiFetch('/api/app/devices/unsubscribe', {
            method: 'POST',
            body: { endpoint },
          });
        } catch (syncErr) {
          console.warn('Backend device unsubscribe failed:', syncErr);
        }
        toast('已取消本机推送订阅', 'info');
        updatePushStatusFromSub();
        await refreshBootstrap();
        return;
      }
      const perm = await Notification.requestPermission();
      if (perm !== 'granted') {
        toast('未授予通知权限', 'warning');
        updatePushStatusFromSub();
        return;
      }
      if (!state.vapidPublicKey) {
        throw new Error('服务端 VAPID 公钥未就绪');
      }
      const sub = await state.swReg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(state.vapidPublicKey),
      });
      state.pushSub = sub;
      const meta = detectDeviceMeta();
      const devName = ($('push-device-name')?.value || meta.name).trim();
      await apiFetch('/api/app/devices', {
        method: 'POST',
        body: {
          name: devName,
          platform: meta.platform,
          device_id: getOrCreateDeviceId(),
          subscription: sub.toJSON(),
        },
      });
      toast('本机推送已开启并完成注册', 'success');
      updatePushStatusFromSub();
      await refreshBootstrap();
    } catch (err) {
      toast(`推送订阅失败：${err.message}`, 'error');
    } finally {
      btn.disabled = false;
    }
  }

  function renderDevicesList() {
    const list = $('devices-list');
    const lbl = $('devices-count-label');
    if (lbl) lbl.textContent = `${state.devices.length} 台`;
    if (!list) return;
    list.textContent = '';

    if (state.devices.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'card empty-state';
      empty.style.padding = '24px 16px';
      empty.innerHTML = '';
      const p = document.createElement('div');
      p.className = 'muted-hint';
      p.textContent = '暂无已订阅设备，点击上方「开启本机推送」即可注册';
      empty.appendChild(p);
      list.appendChild(empty);
      return;
    }

    state.devices.forEach((dev) => {
      const row = document.createElement('div');
      row.className = 'row-item';

      const main = document.createElement('div');
      main.className = 'row-item-main';
      const title = document.createElement('div');
      title.className = 'row-item-title';
      const nameSpan = document.createElement('span');
      nameSpan.textContent = dev.name || dev.id;
      const statusTag = document.createElement('span');
      if (!dev.active) {
        statusTag.className = 'tag danger';
        statusTag.textContent = '已失效';
      } else if (dev.muted) {
        statusTag.className = 'tag warning';
        statusTag.textContent = '静音';
      } else {
        statusTag.className = 'tag success';
        statusTag.textContent = '在线';
      }
      title.append(nameSpan, statusTag);

      const sub = document.createElement('div');
      sub.className = 'row-item-sub';
      sub.textContent = `${dev.platform || 'Web'} · ${dev.endpoint_host || ''} · 最近活跃 ${fmtRelTime(dev.last_seen_at)}`;
      if (dev.last_error) sub.textContent += ` · 错误: ${dev.last_error}`;
      main.append(title, sub);

      const acts = document.createElement('div');
      acts.className = 'row-item-actions';

      const testBtn = document.createElement('button');
      testBtn.type = 'button';
      testBtn.className = 'pill-btn sm';
      testBtn.textContent = '测试推送';
      testBtn.addEventListener('click', async () => {
        try {
          const res = await apiFetch(`/api/app/devices/${encodeURIComponent(dev.id)}/test`, { method: 'POST', body: {} });
          if (res.sent > 0) toast('测试通知已发送至推送网关', 'success');
          else toast(`发送未成功 (failed=${res.failed})`, 'warning');
          refreshBootstrap().catch(() => {});
        } catch (err) {
          toast(err.message, 'error');
        }
      });

      const muteBtn = document.createElement('button');
      muteBtn.type = 'button';
      muteBtn.className = 'pill-btn sm';
      muteBtn.textContent = dev.muted ? '取消静音' : '静音';
      muteBtn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/app/devices/${encodeURIComponent(dev.id)}`, {
            method: 'PUT',
            body: { muted: !dev.muted },
          });
          toast(dev.muted ? '已恢复通知' : '设备已静音', 'info');
          refreshBootstrap().catch(() => {});
        } catch (err) {
          toast(err.message, 'error');
        }
      });

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'pill-btn sm danger-soft';
      delBtn.textContent = '移除';
      delBtn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/app/devices/${encodeURIComponent(dev.id)}`, { method: 'DELETE' });
          toast('设备已移除', 'success');
          refreshBootstrap().catch(() => {});
        } catch (err) {
          toast(err.message, 'error');
        }
      });

      acts.append(testBtn, muteBtn, delBtn);
      row.append(main, acts);
      list.appendChild(row);
    });
  }

  // ---------- Settings: Keys & System ----------
  function renderKeysAndSystem() {
    const list = $('keys-list');
    if (list) {
      list.textContent = '';
      state.keys.forEach((k) => {
        const row = document.createElement('div');
        row.className = 'row-item';

        const main = document.createElement('div');
        main.className = 'row-item-main';
        const t = document.createElement('div');
        t.className = 'row-item-title';
        const nm = document.createElement('span');
        nm.textContent = k.name;
        const sc = document.createElement('span');
        sc.className = 'tag neutral';
        sc.textContent = k.channel_scope ? `限 ${k.channel_scope}` : '全频道';
        t.append(nm, sc);

        const sub = document.createElement('div');
        sub.className = 'row-item-sub mono';
        sub.textContent = k.token;
        main.append(t, sub);

        const acts = document.createElement('div');
        acts.className = 'row-item-actions';
        const cp = document.createElement('button');
        cp.type = 'button';
        cp.className = 'pill-btn sm';
        cp.textContent = '复制';
        cp.addEventListener('click', () => copyStr(k.token, '推送密钥已复制'));
        acts.appendChild(cp);

        if (state.keys.length > 1) {
          const del = document.createElement('button');
          del.type = 'button';
          del.className = 'pill-btn sm danger-soft';
          del.textContent = '删除';
          del.addEventListener('click', async () => {
            try {
              await apiFetch(`/api/app/keys/${k.id}`, { method: 'DELETE' });
              toast('密钥已删除', 'success');
              refreshBootstrap().catch(() => {});
            } catch (err) {
              toast(err.message, 'error');
            }
          });
          acts.appendChild(del);
        }
        row.append(main, acts);
        list.appendChild(row);
      });
      // Bark 式信箱隔离：网页端未登录管理密码时只看默认信箱，明确提示避免误解。
      if (state.mailbox && !state.mailbox.is_admin) {
        const note = document.createElement('div');
        note.className = 'row-item';
        const noteMain = document.createElement('div');
        noteMain.className = 'row-item-main';
        const noteTitle = document.createElement('div');
        noteTitle.className = 'row-item-title';
        noteTitle.textContent = '默认信箱视图';
        const noteSub = document.createElement('div');
        noteSub.className = 'row-item-sub';
        noteSub.textContent = '当前只显示本信箱的消息与密钥；每台设备注册后拥有独立空收件箱。登录管理密码后可在网页端查看全部信箱。';
        noteMain.append(noteTitle, noteSub);
        note.appendChild(noteMain);
        list.appendChild(note);
      }
    }

    if ($('sys-vapid-pub')) $('sys-vapid-pub').value = state.vapidPublicKey || '';
    if ($('sys-vapid-subject')) $('sys-vapid-subject').value = state.settings.vapid_subject || '';
    if ($('sys-bark-url')) $('sys-bark-url').value = state.settings.critical_bark_url || '';
    if ($('btn-logout')) $('btn-logout').hidden = !state.authRequired;
  }

  // ---------- Visual API Builder & Test Bench ----------
  function buildPayloadFromForm(strictJson = false) {
    const mode = $('b-mode').value || 'new';
    const payload = {
      mode,
      channel: $('b-channel').value || 'default',
    };
    const setIf = (k, id) => {
      const v = ($(id)?.value || '').trim();
      if (v) payload[k] = v;
    };
    setIf('title', 'b-title');
    setIf('subtitle', 'b-subtitle');
    setIf('card_key', 'b-card-key');
    setIf('thread', 'b-thread');
    setIf('copy', 'b-copy');
    setIf('url', 'b-url');
    setIf('icon', 'b-icon');
    setIf('image', 'b-image');
    const tagsRaw = ($('b-tags')?.value || '').trim();
    if (tagsRaw) payload.tags = tagsRaw.split(',').map((s) => s.trim()).filter(Boolean);
    payload.level = $('b-level').value || 'active';
    const ttl = parseInt($('b-ttl').value || '0', 10);
    if (ttl > 0) payload.ttl = ttl;
    if ($('b-privacy').checked) payload.privacy = true;
    if ($('b-autocopy').checked) payload.autoCopy = true;
    payload.notify = $('b-notify').checked;
    const body = $('b-body').value || '';
    if (body) payload.body = body;

    const extraRaw = ($('b-extra-json')?.value || '').trim();
    if (extraRaw) {
      try {
        const extra = JSON.parse(extraRaw);
        if (!extra || typeof extra !== 'object' || Array.isArray(extra)) {
          throw new Error('扩展结构化 JSON 必须为 JSON 对象');
        }
        Object.assign(payload, extra);
      } catch (err) {
        if (strictJson) {
          throw new Error(`扩展结构化 JSON 格式错误：${err.message}`);
        }
        payload._invalidExtraJson = true;
      }
    }
    return payload;
  }

  function refreshBuilderCode() {
    const out = $('builder-code-output');
    if (!out) return;
    const payload = buildPayloadFromForm(false);
    if (payload._invalidExtraJson) {
      out.textContent = '// ⚠️ 扩展结构化 JSON 语法有误，请修正后再发送';
      return;
    }
    const origin = window.location.origin;
    const keyToken = (state.keys[0] && state.keys[0].token) || 'YOUR_PUSH_KEY';
    const mode = payload.mode || 'new';

    if (state.codeTab === 'json') {
      out.textContent = JSON.stringify(payload, null, 2);
      return;
    }

    if (state.codeTab === 'url') {
      const title = encodeURIComponent(payload.title || '通知标题');
      const body = encodeURIComponent(payload.body || '推送内容');
      const qs = new URLSearchParams();
      if (payload.channel && payload.channel !== 'default') qs.set('group', payload.channel);
      if (payload.thread) qs.set('thread', payload.thread);
      if (payload.copy) qs.set('copy', payload.copy);
      if (payload.autoCopy) qs.set('autoCopy', '1');
      if (payload.icon) qs.set('icon', payload.icon);
      if (payload.image) qs.set('image', payload.image);
      if (payload.url) qs.set('url', payload.url);
      if (payload.level && payload.level !== 'active') qs.set('level', payload.level);
      if (payload.ttl) qs.set('ttl', String(payload.ttl));
      if (payload.privacy) qs.set('privacy', '1');
      const qstr = qs.toString() ? `?${qs.toString()}` : '';
      out.textContent = `${origin}/p/${keyToken}/${title}/${body}${qstr}`;
      return;
    }

    // cURL
    let method = 'POST';
    let endpoint = `${origin}/api/v1/push`;
    const bodyObj = Object.assign({}, payload);
    if (mode === 'upsert' || mode === 'patch') {
      const ck = encodeURIComponent(payload.card_key || 'demo-card');
      method = mode === 'patch' ? 'PATCH' : 'PUT';
      endpoint = `${origin}/api/v1/cards/${ck}`;
      delete bodyObj.mode;
      delete bodyObj.card_key;
    } else {
      delete bodyObj.mode;
    }
    out.textContent = `curl -X ${method} "${endpoint}" \\\n  -H "Authorization: Bearer ${keyToken}" \\\n  -H "Content-Type: application/json" \\\n  -d '${JSON.stringify(bodyObj, null, 2)}'`;
  }

  function applyBuilderPreset(preset) {
    const reset = () => {
      $('b-mode').value = 'new';
      $('b-channel').value = 'default';
      $('b-title').value = '';
      $('b-subtitle').value = '';
      $('b-card-key').value = '';
      $('b-thread').value = '';
      $('b-tags').value = '';
      $('b-level').value = 'active';
      $('b-copy').value = '';
      $('b-url').value = '';
      $('b-icon').value = '';
      $('b-image').value = '';
      $('b-ttl').value = '0';
      $('b-privacy').checked = false;
      $('b-autocopy').checked = false;
      $('b-notify').checked = true;
      $('b-body').value = '';
      $('b-extra-json').value = '';
    };
    reset();

    if (preset === 'rich') {
      $('b-channel').value = 'ops';
      $('b-title').value = '生产环境发布完成 v2.4.0';
      $('b-subtitle').value = 'poster-core · Raspberry Pi 4B';
      $('b-thread').value = 'Release-2.4';
      $('b-tags').value = '发布, 运维';
      $('b-body').value = '### 变更摘要\n- 新增 **实时数据卡片** 原地增量刷新\n- 完整支持 RFC 8291 Web Push 加密\n\n> 耗时 `14.2s`，健康检查全部通过。';
      $('b-extra-json').value = JSON.stringify({
        actions: [
          { type: 'copy', label: '复制版本号', value: 'v2.4.0', tone: 'accent' },
        ],
      }, null, 2);
    } else if (preset === 'html_card') {
      $('b-channel').value = 'default';
      $('b-title').value = 'HTML 多栏图文卡片示例';
      $('b-subtitle').value = '安全双模渲染 · 自动适配暗黑模式';
      $('b-tags').value = 'HTML, 排版';
      $('b-extra-json').value = JSON.stringify({
        html: '<section style="display:grid;gap:10px"><div style="padding:12px 14px;border-radius:12px;background:linear-gradient(135deg,#2563eb,#7c3aed);color:#fff"><strong>HTML 自由排版卡片</strong><div style="font-size:12px;opacity:0.88;margin-top:2px">支持 Flex / Grid 与安全内联样式</div></div><div style="display:grid;grid-template-columns:1fr 1fr;gap:8px"><div style="padding:10px;border-radius:10px;border:1px solid rgba(128,128,128,0.25)"><strong>零 XSS</strong><div style="font-size:12px;opacity:0.75">双端白名单清洗</div></div><div style="padding:10px;border-radius:10px;border:1px solid rgba(128,128,128,0.25)"><strong>全文可搜</strong><div style="font-size:12px;opacity:0.75">自动入库 FTS5</div></div></div></section>',
      }, null, 2);
    } else if (preset === 'bilingual') {
      $('b-channel').value = 'social';
      $('b-title').value = 'Sam Altman (@sama)';
      $('b-subtitle').value = 'X 社媒动态 · 刚刚';
      $('b-thread').value = 'AI前沿动态';
      $('b-tags').value = 'X, AI';
      $('b-url').value = 'https://x.com/sama';
      $('b-extra-json').value = JSON.stringify({
        bilingual: {
          translation: '下一代推理模型的响应延迟已降低 60%，即日起向全体开发者逐步开放。',
          original: 'Next-gen reasoning latency is down 60%, rolling out to all developers starting today.',
        },
      }, null, 2);
    } else if (preset === 'live_init') {
      $('b-mode').value = 'upsert';
      $('b-channel').value = 'market';
      $('b-card-key').value = 'oil-beijing';
      $('b-title').value = '北京今日油价 & 负载看板';
      $('b-subtitle').value = '原地静默刷新 · 不刷屏';
      $('b-notify').checked = false;
      $('b-extra-json').value = JSON.stringify({
        metrics: [
          { key: '92', label: '92# 汽油', value: '7.46', unit: '元', delta: '+0.08', tone: 'danger' },
          { key: '95', label: '95# 汽油', value: '7.94', unit: '元', delta: '+0.09', tone: 'danger' },
          { key: '0', label: '0# 柴油', value: '7.15', unit: '元', delta: '-0.05', tone: 'success' },
        ],
        progress: { label: '本轮调价窗口进度', percent: 68, tone: 'accent' },
        footer: '数据源：Poster 实时引擎',
      }, null, 2);
    } else if (preset === 'live_patch') {
      $('b-mode').value = 'patch';
      $('b-channel').value = 'market';
      $('b-card-key').value = 'oil-beijing';
      $('b-notify').checked = false;
      const v95 = (7.80 + Math.random() * 0.35).toFixed(2);
      const diff = (Math.random() > 0.5 ? '+' : '-') + (0.02 + Math.random() * 0.08).toFixed(2);
      $('b-extra-json').value = JSON.stringify({
        metrics: {
          '95': { value: v95, delta: diff, tone: diff.startsWith('+') ? 'danger' : 'success' },
        },
        progress: { label: '本轮调价窗口进度', percent: Math.min(100, 70 + Math.floor(Math.random() * 28)), tone: 'success' },
        timeline_append: { text: `95# 汽油报价刷新为 ${v95} 元 (${diff})` },
      }, null, 2);
    } else if (preset === 'otp') {
      $('b-channel').value = 'default';
      $('b-title').value = '登录验证码';
      $('b-body').value = '您的安全验证码为 **839201**，5 分钟内有效（300 秒后自动阅后即焚）。';
      $('b-copy').value = '839201';
      $('b-ttl').value = '300';
      $('b-privacy').checked = true;
      $('b-autocopy').checked = true;
      $('b-level').value = 'timeSensitive';
    }
    refreshBuilderCode();
  }

  // ---------- Channel Modal ----------
  function openChannelModal(ch, defaultParentId = '') {
    $('ch-modal-title').textContent = ch ? `编辑频道 · ${ch.name}` : (defaultParentId ? '新建子分类' : '新建频道');
    $('ch-edit-original-id').value = ch ? ch.id : '';
    $('ch-name').value = ch ? ch.name : '';
    $('ch-id').value = ch ? ch.id : '';
    $('ch-id').disabled = Boolean(ch);
    const parentSel = $('ch-parent');
    if (parentSel) {
      parentSel.textContent = '';
      const noneOpt = document.createElement('option');
      noneOpt.value = '';
      noneOpt.textContent = '无（顶级分类）';
      parentSel.appendChild(noneOpt);
      const hasChildren = Boolean(ch && state.channels.some((c) => c.parent_id === ch.id));
      state.channels.forEach((item) => {
        if (item.parent_id) return;
        if (ch && item.id === ch.id) return;
        const opt = document.createElement('option');
        opt.value = item.id;
        opt.textContent = `${item.name} (${item.id})`;
        parentSel.appendChild(opt);
      });
      parentSel.value = ch ? (ch.parent_id || '') : (defaultParentId || '');
      parentSel.disabled = Boolean((ch && ch.id === 'default') || hasChildren);
    }
    $('ch-icon').value = ch ? (ch.icon || '📌') : '📌';
    $('ch-color').value = ch ? (ch.color || 'accent') : 'accent';
    $('ch-quiet-start').value = ch ? (ch.quiet_start || '') : '';
    $('ch-quiet-end').value = ch ? (ch.quiet_end || '') : '';
    $('ch-retention').value = ch ? String(ch.retention_days || 0) : '0';
    $('ch-show-inbox').checked = ch ? (ch.show_in_inbox !== 0 && ch.show_in_inbox !== false) : true;
    const iconFollow = $('ch-icon-follow');
    if (iconFollow) iconFollow.checked = ch ? !ch.icon_locked : true;
    window.AUI.openModal('channel-modal');
  }

  async function saveChannelModal() {
    const payload = {
      id: ($('ch-edit-original-id').value || $('ch-id').value || '').trim(),
      parent_id: ($('ch-parent')?.value || '').trim(),
      name: ($('ch-name').value || '').trim(),
      icon: ($('ch-icon').value || '📌').trim(),
      icon_locked: $('ch-icon-follow') ? !$('ch-icon-follow').checked : false,
      color: $('ch-color').value || 'accent',
      quiet_start: ($('ch-quiet-start').value || '').trim(),
      quiet_end: ($('ch-quiet-end').value || '').trim(),
      retention_days: parseInt($('ch-retention').value || '0', 10) || 0,
      show_in_inbox: Boolean($('ch-show-inbox')?.checked),
    };
    if (!payload.name) {
      toast('请填写频道名称', 'warning');
      return;
    }
    try {
      await apiFetch('/api/app/channels', { method: 'POST', body: payload });
      invalidateMsgCache();
      window.AUI.closeModal('channel-modal');
      toast('频道已保存', 'success');
      await refreshBootstrap(true);
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // ---------- Instant Launch Snapshot Cache (Async IndexedDB + lightweight fallback) ----------
  // Snapshots are namespaced by mailbox so switching accounts never paints another
  // mailbox's cached content. The global app-shell cache in the SW is intentionally
  // left untouched so the PWA stays available offline.
  const SNAPSHOT_PREFIX = 'poster_boot_snapshot_v1';
  const NS_KEY = 'poster_mailbox_ns_v1';
  const IDB_NAME = 'poster_client_db';
  const IDB_STORE = 'snapshots';
  let _idbPromise = null;
  let _mailboxNs = null;
  let _mailboxGeneration = 0;
  // M2: 快照「清空 -> 写入」串行队列。清空会删除全部快照键，任何写入都必须
  // 排在它之后，避免旧信箱数据写入新命名空间或被后续删除误伤。
  let _snapshotOpQueue = Promise.resolve();

  function nsFromMailbox(mb) {
    if (!mb) return 'public';
    if (mb.is_admin) return 'admin';
    if (mb.owner_key_id !== undefined && mb.owner_key_id !== null) return `k${mb.owner_key_id}`;
    return 'public';
  }

  // 纯函数：按信箱命名空间生成快照键，供 node:test 直接验证分键隔离。
  function buildSnapshotKey(prefix, ns) {
    return `${prefix}::${ns || 'public'}`;
  }

  function nsFromHint() {
    try { return localStorage.getItem(NS_KEY) || 'public'; } catch (_) { return 'public'; }
  }

  function currentMailboxNs() {
    if (_mailboxNs) return _mailboxNs;
    _mailboxNs = state.mailbox ? nsFromMailbox(state.mailbox) : nsFromHint();
    return _mailboxNs;
  }

  function snapshotKey(ns) {
    return buildSnapshotKey(SNAPSHOT_PREFIX, ns || currentMailboxNs());
  }

  function setMailboxNs(ns) {
    _mailboxNs = ns || 'public';
    try { localStorage.setItem(NS_KEY, _mailboxNs); } catch (_) {}
  }

  function openPosterIdb() {
    if (_idbPromise) return _idbPromise;
    if (typeof indexedDB === 'undefined') return Promise.resolve(null);
    _idbPromise = new Promise((resolve) => {
      try {
        const req = indexedDB.open(IDB_NAME, 1);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains(IDB_STORE)) {
            db.createObjectStore(IDB_STORE);
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => resolve(null);
      } catch (_) {
        resolve(null);
      }
    });
    return _idbPromise;
  }

  async function idbGetSnapshot(ns) {
    const db = await openPosterIdb();
    if (!db) return null;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_STORE, 'readonly');
        const req = tx.objectStore(IDB_STORE).get(snapshotKey(ns));
        req.onsuccess = () => resolve(req.result || null);
        req.onerror = () => resolve(null);
      } catch (_) {
        resolve(null);
      }
    });
  }

  async function idbSetSnapshot(snap, ns, gen) {
    // M2: 取号并等待此前排队的清空完成，且写入前复核 generation，避免旧信箱
    // 的异步结果写进新命名空间。
    const ticket = _snapshotOpQueue;
    const db = await openPosterIdb();
    await ticket.catch(() => {});
    if (gen !== undefined && gen !== _mailboxGeneration) return;
    if (!db) return;
    try {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(snap, snapshotKey(ns));
    } catch (_) {}
  }

  async function idbClearAllSnapshots() {
    const db = await openPosterIdb();
    if (!db) return;
    await new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_STORE, 'readwrite');
        const store = tx.objectStore(IDB_STORE);
        const prefix = `${SNAPSHOT_PREFIX}::`;
        if (typeof store.getAllKeys === 'function') {
          const req = store.getAllKeys();
          req.onsuccess = () => {
            (req.result || []).forEach((k) => {
              // Include the pre-namespace key so old cross-mailbox snapshots go away.
              if (typeof k === 'string' && (k === SNAPSHOT_PREFIX || k.indexOf(prefix) === 0)) {
                store.delete(k);
              }
            });
          };
        } else {
          const cur = store.openCursor();
          cur.onsuccess = () => {
            const c = cur.result;
            if (!c) return;
            if (typeof c.key === 'string' && c.key.indexOf(prefix) === 0) c.delete();
            c.continue();
          };
        }
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
        tx.onabort = () => resolve();
      } catch (_) {
        resolve();
      }
    });
  }

  // Drop every cached snapshot, not just the active namespace: on logout or
  // mailbox switch we must not leave a stale namespace behind for the next user.
  // M2: 把 IDB 清空排进串行队列并返回其 Promise；写入方取号等待，确保「删除
  // 完成后才允许新写入」，不会与清空互相覆盖。
  function clearBootSnapshot() {
    try {
      const doomed = [];
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k && k.indexOf(`${SNAPSHOT_PREFIX}::`) === 0) doomed.push(k);
      }
      doomed.forEach((k) => localStorage.removeItem(k));
      localStorage.removeItem(SNAPSHOT_PREFIX);
      localStorage.removeItem(NS_KEY);
    } catch (_) {}
    _snapshotOpQueue = _snapshotOpQueue
      .catch(() => {})
      .then(() => idbClearAllSnapshots())
      .catch(() => {});
    return _snapshotOpQueue;
  }

  // The SW owns the media cache; ask it to purge, and also clean up directly in
  // case no worker is controlling the page. The shell cache is never touched.
  function purgeMailboxMediaCache() {
    const swCtrl = navigator.serviceWorker && navigator.serviceWorker.controller;
    if (swCtrl) {
      try { swCtrl.postMessage({ type: 'PURGE_MEDIA_CACHE' }); } catch (_) {}
    }
    if (typeof window.caches !== 'undefined' && window.caches.delete) {
      window.caches
        .keys()
        .then((keys) => Promise.all(
          (keys || [])
            .filter((k) => k.indexOf('poster-media-') === 0)
            .map((k) => window.caches.delete(k))
        ))
        .catch(() => {});
    }
    _precachedMedia.clear();
  }

  function clearMailboxScopedState() {
    // M2: 一次性作废所有在途请求与快照 hydration，避免旧信箱数据回填。
    _mailboxGeneration += 1;
    // 递增序号使 loadMessages / loadMoreMessages 的响应 seq 检查立即失效。
    state.msgReqSeq += 1;
    if (state.msgAbort) {
      try { state.msgAbort.abort(); } catch (_) {}
      state.msgAbort = null;
    }
    clearBootSnapshot();
    purgeMailboxMediaCache();
    invalidateMsgCache();
    state.allMessagesCache = [];
    state.messages = [];
    state.threadGroups = [];
    state.totalMessages = 0;
    state.liveCards = [];
    state.lastSyncAt = 0;
  }

  // Called on every bootstrap. When the server reports a different mailbox than
  // the one whose snapshot we hydrated from, discard all mailbox-scoped data.
  function syncMailboxNamespace() {
    const next = nsFromMailbox(state.mailbox);
    const prev = _mailboxNs || nsFromHint();
    if (next === prev) {
      setMailboxNs(next);
      return false;
    }
    clearMailboxScopedState();
    setMailboxNs(next);
    return true;
  }

  function saveBootSnapshot() {
    // M2: 捕获 generation；异步写入与 localStorage 都复核，避免旧信箱数据
    // 落到新命名空间。
    const gen = _mailboxGeneration;
    if (gen !== _mailboxGeneration) return;
    const safeMessages = (state.messages || []).slice(0, 25).map((m) => (
      m.privacy ? Object.assign({}, m, { body: '', summary: '私密消息', copy: '', blocks: [] }) : m
    ));
    const snap = {
      ts: Date.now(),
      unread: state.unread,
      channels: state.channels,
      messages: safeMessages,
      totalMessages: state.totalMessages,
      liveCards: state.liveCards,
    };
    const ns = currentMailboxNs();
    idbSetSnapshot(snap, ns, gen);
    // Keep a tiny metadata-only shell in localStorage for synchronous 0ms channel bar paint, then drop old heavy blobs
    try {
      if (gen !== _mailboxGeneration) return;
      localStorage.setItem(snapshotKey(ns), JSON.stringify({
        ts: snap.ts,
        unread: snap.unread,
        channels: snap.channels,
        totalMessages: snap.totalMessages,
      }));
    } catch (_) {}
  }

  function applySnapshotObject(snap) {
    if (!snap || typeof snap !== 'object') return false;
    if (Array.isArray(snap.channels)) state.channels = snap.channels;
    if (Array.isArray(snap.messages) && snap.messages.length) {
      state.messages = snap.messages;
      state.allMessagesCache = snap.messages.slice();
      setMsgCache('||||0|0|0', { items: snap.messages.slice(), total: snap.totalMessages || snap.messages.length });
    }
    if (typeof snap.totalMessages === 'number') state.totalMessages = snap.totalMessages;
    if (Array.isArray(snap.liveCards) && snap.liveCards.length) state.liveCards = snap.liveCards;
    syncAppBadge(snap.unread || 0);
    renderChannelCapsules();
    populateChannelSelects();
    renderChannelsPage();
    renderLiveCardsPage(null, null);
    renderInboxList();
    return true;
  }

  function hydrateFromBootSnapshot() {
    const ns = currentMailboxNs();
    const gen = _mailboxGeneration;
    try {
      const raw = localStorage.getItem(snapshotKey(ns));
      if (raw) applySnapshotObject(JSON.parse(raw));
    } catch (_) {}
    idbGetSnapshot(ns).then((snap) => {
      if (gen !== _mailboxGeneration) return;
      if (snap && state.lastSyncAt === 0) {
        applySnapshotObject(snap);
      }
    });
  }

  // ---------- Auth Modal ----------
  function currentMsgCacheKey() {
    return [
      state.channel || '',
      state.thread || '',
      state.tag || '',
      state.query || '',
      state.unreadOnly ? '1' : '0',
      state.starredOnly ? '1' : '0',
      state.threadView && !state.thread ? '1' : '0',
    ].join('|');
  }

  function setMsgCache(key, entry) {
    if (state.msgCache.has(key)) state.msgCache.delete(key);
    else if (state.msgCache.size >= 24) {
      const oldest = state.msgCache.keys().next().value;
      if (oldest !== undefined) state.msgCache.delete(oldest);
    }
    state.msgCache.set(key, entry);
  }

  function invalidateMsgCache() {
    state.msgCache.clear();
  }

  function openLoginModal() {
    // Login / logout / 401 all cross a mailbox boundary: purge mailbox-scoped
    // snapshots and media, but keep the shell cache for offline availability.
    clearMailboxScopedState();
    renderInboxList();
    renderLiveCardsPage(null, null);
    if (state.sseTimer) {
      clearTimeout(state.sseTimer);
      state.sseTimer = null;
    }
    if (state.sse) {
      try { state.sse.close(); } catch (_) {}
      state.sse = null;
    }
    const errEl = $('auth-error');
    if (errEl) errEl.hidden = true;
    window.AUI.openModal('auth-modal');
    setTimeout(() => $('auth-password')?.focus(), 100);
  }

  async function submitLogin() {
    const pwd = $('auth-password').value || '';
    const errEl = $('auth-error');
    try {
      await apiFetch('/api/app/auth/login', { method: 'POST', body: { password: pwd } });
      window.AUI.closeModal('auth-modal');
      $('auth-password').value = '';
      await bootAuthenticated();
    } catch (err) {
      if (errEl) {
        errEl.textContent = err.message || '密码错误';
        errEl.hidden = false;
      }
    }
  }

  // ---------- Data Loading ----------
  function applyBootstrapData(data, includeFeed = false) {
    state.mailbox = data.mailbox || null;
    // A different mailbox means any hydrated snapshot/media belongs to the
    // previous account; drop it before applying fresh data.
    syncMailboxNamespace();
    state.vapidPublicKey = data.vapid_public_key || '';
    state.channels = data.channels || [];
    state.devices = data.devices || [];
    state.keys = data.keys || [];
    state.settings = data.settings || {};
    state.authRequired = Boolean(data.auth_required);
    syncAppBadge(data.unread || 0);
    renderChannelCapsules();
    populateChannelSelects();
    renderChannelsPage();
    renderDevicesList();
    renderKeysAndSystem();
    refreshBuilderCode();
    if (includeFeed) {
      state.lastSyncAt = Date.now();
      if (data.messages) {
        state.messages = data.messages.items || [];
        state.totalMessages = data.messages.total || 0;
        state.allMessagesCache = state.messages.slice();
        setMsgCache('||||0|0|0', { items: state.messages.slice(), total: state.totalMessages });
        renderInboxList();
      }
      if (data.cards) {
        state.liveCards = data.cards.items || [];
        renderLiveCardsPage(null, null);
      }
      saveBootSnapshot();
    }
  }

  function applyChannelsFromSse(d) {
    if (d && Array.isArray(d.channels)) {
      state.channels = d.channels;
      renderChannelCapsules();
      populateChannelSelects();
      renderChannelsPage();
      return true;
    }
    return false;
  }

  async function refreshBootstrap(includeFeed = false, expectedGen) {
    // M2: 捕获 generation；网络返回后复核，旧信箱响应绝不写入新命名空间。
    const gen = expectedGen === undefined ? _mailboxGeneration : expectedGen;
    const url = includeFeed
      ? `/api/app/bootstrap?include_feed=1&limit=${state.pageSize}`
      : '/api/app/bootstrap';
    const data = await apiFetch(url);
    if (gen !== _mailboxGeneration) return;
    applyBootstrapData(data, includeFeed);
  }

  async function refreshChannelsQuiet(expectedGen) {
    const gen = expectedGen === undefined ? _mailboxGeneration : expectedGen;
    try {
      const res = await apiFetch('/api/app/channels');
      if (gen !== _mailboxGeneration) return;
      state.channels = res.items || [];
      renderChannelCapsules();
      populateChannelSelects();
      renderChannelsPage();
    } catch (_) {}
  }

  async function loadMessages(expectedGen) {
    // M2: 统一捕获 generation，所有异步提交点都复核。
    const gen = expectedGen === undefined ? _mailboxGeneration : expectedGen;
    if (gen !== _mailboxGeneration) return;
    state.page = 1;
    state.loadingMore = false;
    const isThreadMode = state.threadView && !state.thread;
    const cacheKey = currentMsgCacheKey();
    const isDefaultUnfiltered =
      !isThreadMode &&
      !state.channel &&
      !state.thread &&
      !state.tag &&
      !state.query &&
      !state.unreadOnly &&
      !state.starredOnly;

    const cached = state.msgCache.get(cacheKey);
    if (cached) {
      if (isThreadMode) state.threadGroups = cached.items;
      else state.messages = cached.items;
      state.totalMessages = cached.total;
      renderInboxList();
    } else if (!isThreadMode && !state.query && !state.thread && !state.tag && state.allMessagesCache.length) {
      const pre = state.allMessagesCache.filter((m) => {
        if (!isChannelShownInInbox(m.channel)) return false;
        if (state.channel && m.channel !== state.channel) return false;
        if (state.unreadOnly && m.is_read) return false;
        if (state.starredOnly && !m.starred) return false;
        return true;
      });
      state.messages = pre;
      state.totalMessages = pre.length;
      renderInboxList();
    }

    if (state.msgAbort) {
      try { state.msgAbort.abort(); } catch (_) {}
    }
    const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
    state.msgAbort = ctrl;
    const seq = ++state.msgReqSeq;

    const qs = new URLSearchParams();
    if (state.channel) qs.set('channel', state.channel);
    if (!isThreadMode && state.thread) qs.set('thread', state.thread);
    if (state.tag) qs.set('tag', state.tag);
    if (state.query) qs.set('q', state.query);
    if (state.unreadOnly) qs.set('unread', '1');
    if (state.starredOnly) qs.set('starred', '1');
    if (!isThreadMode) qs.set('lite', '1');
    qs.set('limit', String(state.pageSize));
    qs.set('offset', '0');

    const endpoint = isThreadMode ? `/api/app/threads?${qs.toString()}` : `/api/app/messages?${qs.toString()}`;
    try {
      const res = await apiFetch(endpoint, ctrl ? { signal: ctrl.signal } : {});
      if (seq !== state.msgReqSeq || gen !== _mailboxGeneration) return;
      state.lastSyncAt = Date.now();
      const items = res.items || [];
      const total = res.total || 0;
      setMsgCache(cacheKey, { items, total });
      if (isThreadMode) {
        state.threadGroups = items;
      } else {
        state.messages = items;
        if (isDefaultUnfiltered) state.allMessagesCache = items.slice();
      }
      state.totalMessages = total;
      renderInboxList();
      if (isDefaultUnfiltered) saveBootSnapshot();
    } catch (err) {
      if (err && err.name === 'AbortError') return;
      if (seq !== state.msgReqSeq || gen !== _mailboxGeneration) return;
      // M4: 内部兜底，不再向上抛出；裸调用不会产生未捕获的 Promise rejection。
      console.warn('loadMessages failed:', err && err.message ? err.message : err);
    }
  }

  async function loadMoreMessages(expectedGen) {
    const gen = expectedGen === undefined ? _mailboxGeneration : expectedGen;
    if (gen !== _mailboxGeneration) return;
    if (state.loadingMore || !state.hasMore) return;
    const isThreadMode = state.threadView && !state.thread;
    const curList = isThreadMode ? state.threadGroups : state.messages;
    const nextOffset = curList.length;
    if (nextOffset >= state.totalMessages) return;

    state.loadingMore = true;
    renderInboxList();
    const seq = state.msgReqSeq;

    const qs = new URLSearchParams();
    if (state.channel) qs.set('channel', state.channel);
    if (!isThreadMode && state.thread) qs.set('thread', state.thread);
    if (state.tag) qs.set('tag', state.tag);
    if (state.query) qs.set('q', state.query);
    if (state.unreadOnly) qs.set('unread', '1');
    if (state.starredOnly) qs.set('starred', '1');
    if (!isThreadMode) qs.set('lite', '1');
    qs.set('limit', String(state.pageSize));
    qs.set('offset', String(nextOffset));

    const endpoint = isThreadMode ? `/api/app/threads?${qs.toString()}` : `/api/app/messages?${qs.toString()}`;
    try {
      const res = await apiFetch(endpoint);
      if (seq !== state.msgReqSeq || gen !== _mailboxGeneration) return;
      const incoming = res.items || [];
      state.totalMessages = res.total || state.totalMessages;
      if (isThreadMode) {
        state.threadGroups = [...state.threadGroups, ...incoming];
      } else {
        const seen = new Set(state.messages.map((m) => m.id));
        incoming.forEach((m) => { if (!seen.has(m.id)) state.messages.push(m); });
      }
    } catch (err) {
      if (gen !== _mailboxGeneration) return;
      toast(err.message, 'error');
    } finally {
      if (gen === _mailboxGeneration) {
        state.loadingMore = false;
        renderInboxList();
      }
    }
  }

  async function loadLiveCards(expectedGen) {
    // M2/M4: 捕获 generation + 内部 .catch 兜底，裸调用安全。
    const gen = expectedGen === undefined ? _mailboxGeneration : expectedGen;
    try {
      const res = await apiFetch('/api/app/cards');
      if (gen !== _mailboxGeneration) return;
      state.liveCards = res.items || [];
      renderLiveCardsPage(null, null);
    } catch (err) {
      console.warn('loadLiveCards failed:', err && err.message ? err.message : err);
    }
  }

  // M6: 断线补拉不整体回退到第一页。按已加载数量取 limit，把服务端最新列表
  // 与本地已加载的更旧页合并，从而在补拉后仍保留用户翻到的分页深度。
  async function resyncMessages(expectedGen) {
    const gen = expectedGen === undefined ? _mailboxGeneration : expectedGen;
    if (gen !== _mailboxGeneration) return;
    const isThreadMode = state.threadView && !state.thread;
    if (isThreadMode) {
      // 话题分组由服务端计算，保持常规刷新即可。
      await loadMessages(gen);
      return;
    }
    const limit = Math.max(state.pageSize, (state.messages || []).length);
    const qs = new URLSearchParams();
    if (state.channel) qs.set('channel', state.channel);
    if (state.thread) qs.set('thread', state.thread);
    if (state.tag) qs.set('tag', state.tag);
    if (state.query) qs.set('q', state.query);
    if (state.unreadOnly) qs.set('unread', '1');
    if (state.starredOnly) qs.set('starred', '1');
    qs.set('lite', '1');
    qs.set('limit', String(limit));
    qs.set('offset', '0');
    try {
      const res = await apiFetch(`/api/app/messages?${qs.toString()}`);
      if (gen !== _mailboxGeneration) return;
      const incoming = res.items || [];
      const byId = new Map();
      incoming.forEach((m) => byId.set(m.id, m));
      // 仅当服务端返回满页时才保留本地未覆盖的更旧页，避免把已删除消息复活。
      if (incoming.length >= limit) {
        (state.messages || []).forEach((m) => { if (!byId.has(m.id)) byId.set(m.id, m); });
      }
      state.messages = [...byId.values()];
      state.totalMessages = res.total || state.messages.length;
      state.allMessagesCache = state.messages.slice();
      state.lastSyncAt = Date.now();
      renderInboxList();
      saveBootSnapshot();
    } catch (err) {
      console.warn('resyncMessages failed:', err && err.message ? err.message : err);
    }
  }

  // ---------- SSE Live Stream ----------
  function setSseUi(mode, label) {
    const pill = $('sse-pill');
    const txt = $('sse-label');
    if (pill) {
      pill.classList.remove('live', 'offline');
      if (mode) pill.classList.add(mode);
    }
    if (txt) txt.textContent = label;
  }

  function scheduleSSEReconnect() {
    if (state.sseTimer) {
      clearTimeout(state.sseTimer);
      state.sseTimer = null;
    }
    const jitter = Math.floor(Math.random() * 500);
    const wait = state.sseRetryMs + jitter;
    state.sseRetryMs = Math.min(15000, Math.floor(state.sseRetryMs * 1.6));
    state.sseTimer = setTimeout(() => {
      state.sseTimer = null;
      connectSSE();
    }, wait);
  }

  function matchesInboxFilter(msg) {
    if (!msg) return false;
    if (!isChannelShownInInbox(msg.channel)) return false;
    if (state.channel && msg.channel !== state.channel) return false;
    if (state.thread && msg.thread !== state.thread) return false;
    if (state.tag && !(msg.tags || []).includes(state.tag)) return false;
    if (state.unreadOnly && msg.is_read) return false;
    if (state.starredOnly && !msg.starred) return false;
    if (state.query) return false;
    return true;
  }

  function connectSSE() {
    if (state.sseTimer) {
      clearTimeout(state.sseTimer);
      state.sseTimer = null;
    }
    if (state.sse) {
      try { state.sse.close(); } catch (_) {}
      state.sse = null;
    }
    const es = new EventSource('/api/app/stream', { withCredentials: true });
    state.sse = es;

    es.addEventListener('connected', (ev) => {
      state.sseRetryMs = 1200;
      setSseUi('live', '实时');
      // M6: 只相信服务端 d.resync，不再因「曾经连过」而在每次重连都全量补拉。
      let needsResync = false;
      try {
        const d = JSON.parse(ev.data || '{}');
        if (typeof d.unread === 'number') syncAppBadge(d.unread);
        // 服务端根据 Last-Event-ID 判断这是断线重连，显式要求补拉。
        if (d.resync === true) needsResync = true;
      } catch (err) {
        console.warn('SSE connected parse error:', err);
      }
      if (needsResync) {
        // M2: SSE 补拉统一捕获/复核 generation，避免旧信箱响应回填新命名空间。
        const gen = _mailboxGeneration;
        invalidateMsgCache();
        resyncMessages(gen).catch(() => {});
        loadLiveCards(gen).catch(() => {});
        refreshChannelsQuiet(gen);
      }
    });

    es.addEventListener('message_new', (ev) => {
      try {
        invalidateMsgCache();
        const d = JSON.parse(ev.data || '{}');
        if (typeof d.unread === 'number') syncAppBadge(d.unread);
        const gotChannels = applyChannelsFromSse(d);
        if (d.message) {
          if (isChannelShownInInbox(d.message.channel)) {
            state.allMessagesCache = [d.message, ...state.allMessagesCache.filter((m) => m.id !== d.message.id)].slice(0, state.pageSize);
          }
          if (state.threadView && !state.thread) {
            loadMessages().catch(() => {});
          } else if (matchesInboxFilter(d.message)) {
            const existed = state.messages.some((m) => m.id === d.message.id);
            const rest = state.messages.filter((m) => m.id !== d.message.id);
            if (d.message.pinned) {
              state.messages = [d.message, ...rest];
            } else {
              const pinned = rest.filter((m) => m.pinned);
              const unpinned = rest.filter((m) => !m.pinned);
              state.messages = [...pinned, d.message, ...unpinned];
            }
            if (!existed) state.totalMessages += 1;
            renderInboxList();
          }
          if (!gotChannels) refreshChannelsQuiet();
        }
      } catch (err) {
        console.warn('SSE message_new error:', err);
      }
    });

    es.addEventListener('message_update', (ev) => {
      try {
        invalidateMsgCache();
        const d = JSON.parse(ev.data || '{}');
        if (typeof d.unread === 'number') syncAppBadge(d.unread);
        const gotChannels = applyChannelsFromSse(d);
        if (d.message) {
          const aidx = state.allMessagesCache.findIndex((m) => m.id === d.message.id);
          if (aidx >= 0) state.allMessagesCache[aidx] = d.message;
          updateLocalMessage(d.message);
          if (state.activeDetailId === d.message.id) renderDetailModal(d.message);
          if (state.threadView && !state.thread) loadMessages().catch(() => {});
        }
        if (!gotChannels) refreshChannelsQuiet();
      } catch (err) {
        console.warn('SSE message_update error:', err);
      }
    });

    es.addEventListener('card_patch', (ev) => {
      try {
        invalidateMsgCache();
        const d = JSON.parse(ev.data || '{}');
        if (typeof d.unread === 'number') syncAppBadge(d.unread);
        applyChannelsFromSse(d);
        const card = d.message;
        if (!card) return;
        const aidx = state.allMessagesCache.findIndex((m) => m.id === card.id);
        if (aidx >= 0) state.allMessagesCache[aidx] = card;
        const idx = state.liveCards.findIndex((c) => c.id === card.id || (card.card_key && c.card_key === card.card_key));
        if (idx >= 0) {
          if ((card.revision || 0) < (state.liveCards[idx].revision || 0)) return;
          state.liveCards[idx] = card;
        } else {
          state.liveCards.unshift(card);
        }
        renderLiveCardsPage(card.card_key, d.changed_metrics || []);

        const midx = state.messages.findIndex((m) => m.id === card.id);
        if (midx >= 0 && (card.revision || 0) >= (state.messages[midx].revision || 0)) {
          state.messages[midx] = card;
          renderInboxList();
        }
        if (state.activeDetailId === card.id) renderDetailModal(card);
      } catch (err) {
        console.warn('SSE card_patch error:', err);
      }
    });

    es.addEventListener('message_delete', (ev) => {
      try {
        invalidateMsgCache();
        const d = JSON.parse(ev.data || '{}');
        if (typeof d.unread === 'number') syncAppBadge(d.unread);
        const gotChannels = applyChannelsFromSse(d);
        const prevLen = state.messages.length;
        state.messages = state.messages.filter((m) => m.id !== d.id);
        state.allMessagesCache = state.allMessagesCache.filter((m) => m.id !== d.id);
        if (state.messages.length < prevLen && state.totalMessages > 0) {
          state.totalMessages -= 1;
        }
        state.liveCards = state.liveCards.filter((c) => c.id !== d.id);
        if (state.threadView && !state.thread) loadMessages().catch(() => {});
        else renderInboxList();
        renderLiveCardsPage(null, null);
        if (!gotChannels) refreshChannelsQuiet();
      } catch (err) {
        console.warn('SSE message_delete error:', err);
      }
    });

    es.addEventListener('badge_sync', (ev) => {
      try {
        invalidateMsgCache();
        const d = JSON.parse(ev.data || '{}');
        if (typeof d.unread === 'number') syncAppBadge(d.unread);
        const gotChannels = applyChannelsFromSse(d);
        // M4: 裸调用补上 .catch，杜绝未处理的 rejection。
        loadMessages().catch(() => {});
        if (!gotChannels) refreshChannelsQuiet();
      } catch (err) {
        console.warn('SSE badge_sync error:', err);
      }
    });

    es.addEventListener('channel_update', (ev) => {
      let gotChannels = false;
      try {
        invalidateMsgCache();
        const d = JSON.parse(ev.data || '{}');
        if (typeof d.unread === 'number') syncAppBadge(d.unread);
        gotChannels = applyChannelsFromSse(d);
        if (d.deleted && state.channel === d.deleted) {
          state.channel = '';
          state.page = 1;
        }
        loadMessages().catch(() => {});
      } catch (_) {}
      if (!gotChannels) refreshChannelsQuiet();
    });

    es.addEventListener('close', () => {
      setSseUi('offline', '重连中');
      try { es.close(); } catch (_) {}
      state.sse = null;
      scheduleSSEReconnect();
    });

    es.onerror = () => {
      setSseUi('offline', '重连中');
      try { es.close(); } catch (_) {}
      state.sse = null;
      scheduleSSEReconnect();
    };
  }

  // ---------- Demo Helpers ----------
  async function createDemoLiveCard() {
    await apiFetch('/api/app/push-test', {
      method: 'POST',
      body: {
        mode: 'upsert',
        kind: 'live_card',
        card_key: 'demo-oil-ops',
        channel: 'market',
        title: '油价与树莓派实时监控',
        subtitle: '原地增量刷新 · 含近 24 次趋势曲线',
        notify: false,
        metrics: [
          { key: '95', label: '95# 汽油', value: '7.94', unit: '元', delta: '+0.09', tone: 'danger' },
          { key: 'cpu', label: 'Pi CPU 温度', value: '48.2', unit: '°C', delta: '-1.1', tone: 'success' },
          { key: 'mem', label: '内存占用', value: '34', unit: '%', delta: '+2%', tone: 'accent' },
        ],
        progress: { label: '每日数据同步进度', percent: 72, tone: 'accent' },
        timeline: [{ time: fmtDateTime(Date.now() / 1000).slice(11), text: '实时卡片初始化完成' }],
        footer: '点击「模拟原地刷新」体验无打扰实时更新',
      },
    });
    toast('已创建演示实时卡', 'success');
    await loadLiveCards();
  }

  async function patchFirstLiveCardDemo() {
    const target = state.liveCards[0];
    if (!target || !target.card_key) return;
    const mBlk = (target.blocks || []).find((b) => b.type === 'metrics' && Array.isArray(b.items) && b.items.length);
    const patchMetrics = {};
    if (mBlk) {
      mBlk.items.slice(0, 2).forEach((it) => {
        const cur = parseFloat(String(it.value).replace(/[^\d.-]/g, '')) || 50;
        const deltaNum = Number(((Math.random() - 0.45) * Math.max(0.2, cur * 0.04)).toFixed(2));
        const nextVal = Math.max(0.1, cur + deltaNum).toFixed(cur < 20 ? 2 : 1);
        const sign = deltaNum >= 0 ? '+' : '';
        patchMetrics[it.key || it.label] = {
          value: nextVal,
          delta: `${sign}${deltaNum}`,
          tone: deltaNum >= 0 ? 'danger' : 'success',
        };
      });
    }
    const pct = Math.min(100, Math.max(10, Math.floor(40 + Math.random() * 58)));
    await apiFetch('/api/app/push-test', {
      method: 'POST',
      body: {
        mode: 'patch',
        card_key: target.card_key,
        notify: false,
        metrics: patchMetrics,
        progress: { label: '实时同步进度', percent: pct, tone: pct > 80 ? 'success' : 'accent' },
        timeline_append: { text: `静默刷新成功 (v${(target.revision || 1) + 1})` },
      },
    });
    toast('已原地静默刷新（未新增消息、未增加未读）', 'success');
  }

  // ---------- Deep Link Handling ----------
  function checkHashRoute() {
    const hash = window.location.hash || '';
    const mMatch = hash.match(/m=(\d+)/);
    if (mMatch) {
      openMessageDetail(Number(mMatch[1]));
      return;
    }
    if (hash.includes('tab=inbox')) window.AUI.switchPage('p-inbox', '收件箱');
    else if (hash.includes('tab=cards')) window.AUI.switchPage('p-cards', '实时卡');
    else if (hash.includes('tab=channels')) window.AUI.switchPage('p-channels', '频道');
    else if (hash.includes('tab=settings')) window.AUI.switchPage('p-settings', '设置');
  }

  // ---------- Event Bindings ----------
  function bindEvents() {
    // Theme toggle
    $('theme-toggle')?.addEventListener('click', () => window.AUI.cycleTheme());

    // Dock navigation
    document.querySelectorAll('.dock .dock-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        window.AUI.switchPage(btn.dataset.page, btn.dataset.title, btn, { syncHash: false });
        if (btn.dataset.page === 'p-cards') loadLiveCards();
        else if (btn.dataset.page === 'p-channels') refreshChannelsQuiet();
        else if (btn.dataset.page === 'p-settings') {
          requestAnimationFrame(() => window.AUI.refreshSegmentedControls());
        }
      });
    });

    // Quick compose jump
    $('btn-quick-compose')?.addEventListener('click', () => {
      window.AUI.switchPage('p-settings', '设置', null, { syncHash: false });
      const segBtn = document.querySelector('#settings-seg .segment-btn[data-subview="set-builder"]');
      if (segBtn) window.AUI.switchSubView('.settings-subview', 'set-builder', segBtn);
      refreshBuilderCode();
    });

    $('btn-goto-cards')?.addEventListener('click', () => {
      window.AUI.switchPage('p-cards', '实时卡', null, { syncHash: false });
      loadLiveCards();
    });

    // Settings Segmented Control
    document.querySelectorAll('#settings-seg .segment-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        window.AUI.switchSubView('.settings-subview', btn.dataset.subview, btn);
        if (btn.dataset.subview === 'set-builder') refreshBuilderCode();
      });
    });

    // Modal close buttons
    document.querySelectorAll('[data-close-modal]').forEach((btn) => {
      btn.addEventListener('click', () => window.AUI.closeModal(btn.dataset.closeModal));
    });

    // Inbox search & filters
    const searchEl = $('inbox-search');
    const clearSearchBtn = $('btn-search-clear');
    searchEl?.addEventListener('input', () => {
      state.query = searchEl.value.trim();
      if (clearSearchBtn) clearSearchBtn.hidden = !state.query;
      clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(() => {
        state.page = 1;
        loadMessages();
      }, 220);
    });
    clearSearchBtn?.addEventListener('click', () => {
      searchEl.value = '';
      state.query = '';
      clearSearchBtn.hidden = true;
      state.page = 1;
      loadMessages();
    });

    $('filter-unread')?.addEventListener('click', (e) => {
      state.unreadOnly = !state.unreadOnly;
      e.currentTarget.classList.toggle('active', state.unreadOnly);
      e.currentTarget.setAttribute('aria-pressed', String(state.unreadOnly));
      state.page = 1;
      loadMessages();
    });

    $('filter-starred')?.addEventListener('click', (e) => {
      state.starredOnly = !state.starredOnly;
      e.currentTarget.classList.toggle('active', state.starredOnly);
      e.currentTarget.setAttribute('aria-pressed', String(state.starredOnly));
      state.page = 1;
      loadMessages();
    });

    $('toggle-thread-view')?.addEventListener('click', (e) => {
      state.threadView = !state.threadView;
      e.currentTarget.classList.toggle('active', state.threadView);
      e.currentTarget.setAttribute('aria-pressed', String(state.threadView));
      state.page = 1;
      loadMessages();
    });

    $('btn-clear-subfilter')?.addEventListener('click', () => {
      state.thread = '';
      state.tag = '';
      state.page = 1;
      loadMessages();
    });

    $('btn-mark-all-read')?.addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/app/messages/read-all', {
          method: 'POST',
          body: { channel: state.channel },
        });
        syncAppBadge(res.unread || 0);
        toast(`已标为已读 (${res.updated || 0} 条)`, 'success');
        loadMessages();
        refreshChannelsQuiet();
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('btn-empty-demo')?.addEventListener('click', async () => {
      try {
        await apiFetch('/api/app/push-test', {
          method: 'POST',
          body: {
            channel: 'default',
            title: '欢迎使用 Poster 推送中心',
            subtitle: '自托管富文本与实时卡片',
            thread: '入门指南',
            tags: ['欢迎', 'Markdown'],
            body: '### 已就绪的能力\n- **无字符限制** 富文本 Markdown\n- **结构化数据块**：指标卡、双语对照、多图画廊、进度条\n- **原地静默刷新**：实时看板零打扰更新\n\n点击底部「设置」可开启本机原生 Web Push 通知。',
            copy: 'POSTER-READY',
          },
        });
        toast('已发送示例消息', 'success');
        loadMessages();
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    // Live Cards Demo Buttons
    $('btn-demo-card')?.addEventListener('click', createDemoLiveCard);
    $('btn-empty-card-demo')?.addEventListener('click', createDemoLiveCard);
    $('btn-demo-patch')?.addEventListener('click', patchFirstLiveCardDemo);

    // Channels
    $('btn-new-channel')?.addEventListener('click', () => openChannelModal(null));
    $('btn-save-channel')?.addEventListener('click', saveChannelModal);

    // Web Push toggle
    $('btn-push-toggle')?.addEventListener('click', toggleWebPush);

    // Visual API Builder
    document.querySelectorAll('#builder-presets [data-preset]').forEach((btn) => {
      btn.addEventListener('click', () => applyBuilderPreset(btn.dataset.preset));
    });

    [
      'b-mode', 'b-channel', 'b-title', 'b-subtitle', 'b-card-key', 'b-thread',
      'b-tags', 'b-level', 'b-copy', 'b-url', 'b-icon', 'b-image', 'b-ttl',
      'b-privacy', 'b-autocopy', 'b-notify', 'b-body', 'b-extra-json',
    ].forEach((id) => {
      const el = $(id);
      if (!el) return;
      el.addEventListener('input', refreshBuilderCode);
      el.addEventListener('change', refreshBuilderCode);
    });

    document.querySelectorAll('#builder-code-tabs [data-codetab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.codeTab = btn.dataset.codetab;
        document.querySelectorAll('#builder-code-tabs [data-codetab]').forEach((b) => b.classList.toggle('active', b === btn));
        refreshBuilderCode();
      });
    });

    $('btn-copy-snippet')?.addEventListener('click', () => {
      copyStr($('builder-code-output')?.textContent || '', '调用代码已复制');
    });

    $('btn-builder-send')?.addEventListener('click', async () => {
      const status = $('builder-send-status');
      const btn = $('btn-builder-send');
      btn.disabled = true;
      try {
        const payload = buildPayloadFromForm(true);
        const res = await apiFetch('/api/app/push-test', { method: 'POST', body: payload });
        const msg = res.patched
          ? `实时卡已静默刷新至 v${res.revision}`
          : (res.scheduled ? '定时推送已入队' : `推送成功 (ID #${res.message?.id || 0})`);
        if (status) status.textContent = msg;
        toast(msg, 'success');
        loadMessages();
        loadLiveCards();
        refreshChannelsQuiet();
      } catch (err) {
        if (status) status.textContent = err.message;
        toast(err.message, 'error');
      } finally {
        btn.disabled = false;
      }
    });

    // Keys & System
    $('btn-create-key')?.addEventListener('click', async () => {
      const name = ($('key-name-input')?.value || '').trim() || '新推送密钥';
      const scope = $('key-scope-select')?.value || '';
      try {
        await apiFetch('/api/app/keys', { method: 'POST', body: { name, channel_scope: scope } });
        $('key-name-input').value = '';
        toast('新密钥已生成', 'success');
        refreshBootstrap().catch(() => {});
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('btn-copy-vapid')?.addEventListener('click', () => {
      copyStr(state.vapidPublicKey, 'VAPID 公钥已复制');
    });

    $('btn-save-settings')?.addEventListener('click', async () => {
      try {
        await apiFetch('/api/app/settings', {
          method: 'PUT',
          body: {
            vapid_subject: ($('sys-vapid-subject')?.value || '').trim(),
            critical_bark_url: ($('sys-bark-url')?.value || '').trim(),
          },
        });
        toast('系统配置已保存', 'success');
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('btn-logout')?.addEventListener('click', async () => {
      try {
        await apiFetch('/api/app/auth/logout', { method: 'POST', body: {} });
        if (state.sse) {
          try { state.sse.close(); } catch (_) {}
          state.sse = null;
        }
        openLoginModal();
      } catch (err) {
        toast(`退出登录失败：${err.message}`, 'error');
      }
    });

    // Auth Login
    $('btn-auth-submit')?.addEventListener('click', submitLogin);
    $('auth-password')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') submitLogin();
    });

    // Hash change deep-link
    window.addEventListener('hashchange', checkHashRoute);

    // Builder image upload & clipboard screenshot paste
    const uploadBuilderFile = async (file) => {
      if (!file) return;
      const upBtn = $('btn-upload-image');
      if (upBtn) {
        upBtn.disabled = true;
        upBtn.textContent = '上传中…';
      }
      try {
        const resp = await fetch('/api/v1/media', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': file.type || 'application/octet-stream' },
          body: file,
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) throw new Error(data.message || `上传失败 (${resp.status})`);
        const imgInput = $('b-image');
        if (imgInput && data.url) {
          imgInput.value = data.url;
          refreshBuilderCode();
        }
        toast(`图片已上传：${data.url}`, 'success');
      } catch (err) {
        toast(err.message, 'error');
      } finally {
        if (upBtn) {
          upBtn.disabled = false;
          upBtn.textContent = '上传';
        }
      }
    };

    $('btn-upload-image')?.addEventListener('click', () => $('b-image-file')?.click());
    $('b-image-file')?.addEventListener('change', (e) => {
      const f = e.target.files && e.target.files[0];
      if (f) uploadBuilderFile(f);
      e.target.value = '';
    });
    $('set-builder')?.addEventListener('paste', (e) => {
      const items = e.clipboardData && e.clipboardData.items;
      if (!items) return;
      for (const item of Array.from(items)) {
        if (item.type && item.type.startsWith('image/')) {
          const f = item.getAsFile();
          if (f) {
            e.preventDefault();
            uploadBuilderFile(f);
            break;
          }
        }
      }
    });

    // Pull-down gesture to dismiss bottom-sheet modals (iOS HIG feel)
    ['msg-detail-modal', 'channel-modal'].forEach((modalId) => {
      const overlay = $(modalId);
      const sheet = overlay?.querySelector('.modal-sheet');
      if (!overlay || !sheet) return;
      let startY = 0;
      let dy = 0;
      let dragging = false;
      sheet.addEventListener('touchstart', (e) => {
        if (e.touches.length !== 1) return;
        const target = e.target;
        const inHeader = Boolean(target.closest('.sheet-grabber, .modal-header'));
        const bodyEl = sheet.querySelector('.modal-body');
        const atTop = !bodyEl || bodyEl.scrollTop <= 0;
        if (!inHeader && !atTop) return;
        startY = e.touches[0].clientY;
        dy = 0;
        dragging = inHeader || atTop;
        sheet._fromHeader = inHeader;
      }, { passive: true });
      sheet.addEventListener('touchmove', (e) => {
        if (!dragging || e.touches.length !== 1) return;
        const delta = e.touches[0].clientY - startY;
        if (delta <= 0) {
          if (!sheet._fromHeader) dragging = false;
          return;
        }
        if (e.cancelable) e.preventDefault();
        dy = delta;
        sheet.style.transition = 'none';
        sheet.style.transform = `translate3d(0, ${Math.min(420, dy * 0.85)}px, 0)`;
      }, { passive: false });
      const endDrag = () => {
        if (!dragging) return;
        dragging = false;
        const finalDy = dy;
        dy = 0;
        sheet.style.transition = '';
        sheet.style.transform = '';
        if (finalDy > 88) {
          window.AUI.closeModal(modalId);
        }
      };
      sheet.addEventListener('touchend', endDrag, { passive: true });
      sheet.addEventListener('touchcancel', endDrag, { passive: true });
    });

    // Multi-image Lightbox navigation, double-tap/wheel/pinch zoom & swipe
    $('lightbox-prev')?.addEventListener('click', (e) => { e.stopPropagation(); stepLightbox(-1); });
    $('lightbox-next')?.addEventListener('click', (e) => { e.stopPropagation(); stepLightbox(1); });
    const lbImg = $('lightbox-img');
    const lbStage = $('lightbox-stage');
    if (lbImg && lbStage) {
      let lastTap = 0;
      let pinchStartDist = 0;
      let pinchStartScale = 1;
      let panStartX = 0;
      let panStartY = 0;
      let swipeStartX = 0;

      lbImg.addEventListener('dblclick', (e) => {
        e.stopPropagation();
        state.lb.scale = state.lb.scale > 1.1 ? 1 : 2.4;
        state.lb.tx = 0;
        state.lb.ty = 0;
        applyLightboxTransform();
      });

      lbStage.addEventListener('wheel', (e) => {
        e.preventDefault();
        const next = Math.max(1, Math.min(4, state.lb.scale + (e.deltaY < 0 ? 0.25 : -0.25)));
        state.lb.scale = next;
        if (next <= 1.01) { state.lb.tx = 0; state.lb.ty = 0; }
        applyLightboxTransform();
      }, { passive: false });

      lbStage.addEventListener('touchstart', (e) => {
        if (e.touches.length === 2) {
          pinchStartDist = Math.hypot(
            e.touches[0].clientX - e.touches[1].clientX,
            e.touches[0].clientY - e.touches[1].clientY
          );
          pinchStartScale = state.lb.scale || 1;
        } else if (e.touches.length === 1) {
          const now = Date.now();
          if (now - lastTap < 280) {
            state.lb.scale = state.lb.scale > 1.1 ? 1 : 2.4;
            state.lb.tx = 0;
            state.lb.ty = 0;
            applyLightboxTransform();
            lastTap = 0;
            return;
          }
          lastTap = now;
          swipeStartX = e.touches[0].clientX;
          panStartX = e.touches[0].clientX - state.lb.tx;
          panStartY = e.touches[0].clientY - state.lb.ty;
        }
      }, { passive: true });

      lbStage.addEventListener('touchmove', (e) => {
        if (e.touches.length === 2 && pinchStartDist > 0) {
          if (e.cancelable) e.preventDefault();
          const dist = Math.hypot(
            e.touches[0].clientX - e.touches[1].clientX,
            e.touches[0].clientY - e.touches[1].clientY
          );
          state.lb.scale = Math.max(1, Math.min(4, pinchStartScale * (dist / pinchStartDist)));
          if (state.lb.scale <= 1.01) { state.lb.tx = 0; state.lb.ty = 0; }
          applyLightboxTransform();
        } else if (e.touches.length === 1 && state.lb.scale > 1.02) {
          if (e.cancelable) e.preventDefault();
          state.lb.tx = e.touches[0].clientX - panStartX;
          state.lb.ty = e.touches[0].clientY - panStartY;
          applyLightboxTransform();
        }
      }, { passive: false });

      lbStage.addEventListener('touchend', (e) => {
        if (state.lb.scale <= 1.02 && swipeStartX && e.changedTouches && e.changedTouches.length === 1) {
          const diffX = e.changedTouches[0].clientX - swipeStartX;
          if (Math.abs(diffX) > 64 && (state.lb.items || []).length > 1) {
            stepLightbox(diffX < 0 ? 1 : -1);
          }
        }
        swipeStartX = 0;
        pinchStartDist = 0;
      }, { passive: true });
    }

    // Keyboard shortcuts (Lightbox arrows, Detail J/K/S, Inbox '/' search)
    document.addEventListener('keydown', (e) => {
      const tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : '';
      const inInput = tag === 'input' || tag === 'textarea' || tag === 'select' || e.target?.isContentEditable;
      const lbOpen = $('lightbox-modal')?.classList.contains('active');
      if (lbOpen) {
        if (e.key === 'ArrowLeft') { e.preventDefault(); stepLightbox(-1); }
        else if (e.key === 'ArrowRight') { e.preventDefault(); stepLightbox(1); }
        return;
      }
      if (inInput) return;
      const detailOpen = $('msg-detail-modal')?.classList.contains('active');
      if (detailOpen) {
        if (e.key === 'j' || e.key === 'ArrowRight') { $('btn-detail-next')?.click(); }
        else if (e.key === 'k' || e.key === 'ArrowLeft') { $('btn-detail-prev')?.click(); }
        else if (e.key === 's') { $('btn-detail-star')?.click(); }
        return;
      }
      if (e.key === '/') {
        const sInput = $('inbox-search');
        if (sInput && $('p-inbox')?.classList.contains('active')) {
          e.preventDefault();
          sInput.focus();
        }
      }
    });

    // Foreground wakeup & network recovery instant self-healing
    const healRealtimeOnResume = () => {
      if (document.visibilityState === 'hidden') return;
      const stale = Date.now() - (state.lastSyncAt || 0) > 15000;
      const sseDead = !state.sse || state.sse.readyState === 2;
      if (sseDead) connectSSE();
      if (stale || sseDead) {
        loadMessages().catch(() => {});
        loadLiveCards().catch(() => {});
        refreshChannelsQuiet();
      }
    };
    document.addEventListener('visibilitychange', healRealtimeOnResume);
    window.addEventListener('online', healRealtimeOnResume);

    // Native pinch zoom is allowed across the PWA. Only the lightbox, which has
    // its own pinch/pan implementation, suppresses the iOS gesture event.
    document.addEventListener('gesturestart', (e) => {
      if (e.target && e.target.closest && e.target.closest('#lightbox-modal')) {
        e.preventDefault();
      }
    }, { passive: false });
  }

  // ---------- Boot ----------
  async function bootAuthenticated() {
    await refreshBootstrap(true);
    connectSSE();
    initServiceWorkerAndPush();
    if (navigator.storage && typeof navigator.storage.persist === 'function') {
      navigator.storage.persist().catch(() => {});
    }
    if (!state.builderInitialized) {
      state.builderInitialized = true;
      applyBuilderPreset('rich');
    }
    checkHashRoute();
  }

  async function boot() {
    if (
      typeof CSS !== 'undefined' &&
      CSS.supports('backdrop-filter', 'url(#poster-liquid-glass)') &&
      /Chrome|Chromium|Edg/i.test(navigator.userAgent || '')
    ) {
      document.documentElement.classList.add('lg-refract');
    }
    bindEvents();
    // Instant paint from last cached snapshot before network completes
    hydrateFromBootSnapshot();
    try {
      // Single-roundtrip boot (replaces /auth/status -> /bootstrap -> /messages + /cards waterfall)
      await bootAuthenticated();
    } catch (err) {
      if (err && err.message === '请先登录') return;
      toast(`初始化失败：${err.message}`, 'error');
    }
  }

  // M4: 全局未处理 Promise rejection 兜底 + 节流 toast，避免静默失败刷屏。
  // 关键网络函数已在内部 .catch 兜底，这里是最后一道防线。
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    let _lastRejectionToast = 0;
    window.addEventListener('unhandledrejection', (event) => {
      const reason = event && event.reason;
      const msg = reason && reason.message ? reason.message : String(reason || '未知错误');
      console.warn('unhandledrejection:', reason);
      const now = Date.now();
      if (now - _lastRejectionToast > 8000) {
        _lastRejectionToast = now;
        toast(`网络请求异常：${msg}`, 'error');
      }
    });
  }

  // 纯逻辑函数导出：供 Node 内置 node:test 脚手架直接 require 验证，无第三方依赖。
  // 浏览器中不存在 module，因此不会有任何运行时影响。
  const _pureApi = {
    inboxItemKey,
    nsFromMailbox,
    buildSnapshotKey,
    safeHttpUrl,
    deriveIdempotencyCardKey,
    stableStringify,
    fnvHashHex,
  };
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = _pureApi;
  }
  if (typeof globalThis !== 'undefined') {
    globalThis.PosterPure = _pureApi;
  }

  // Node 中 require 本文件时没有 document，跳过 DOM 引导即可安全加载纯函数。
  if (typeof document !== 'undefined') {
    document.addEventListener('DOMContentLoaded', boot);
  }
})();
