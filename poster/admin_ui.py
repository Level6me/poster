"""AUI 2.0 (Apple HIG Frosted Glass WebUI) Admin Console for Poster Server (/admin)."""
from __future__ import annotations

import html
import json


def render_admin_console(
    *,
    rp_name: str = "Poster",
    version: str = "1.2.0",
    has_users: bool = True,
    allow_public_registration: bool = False,
    allow_password_login: bool = False,
) -> str:
    safe_title = html.escape(rp_name or "Poster")
    cfg = (
        json.dumps(
            {
                "rpName": rp_name or "Poster",
                "version": version,
                "hasUsers": bool(has_users),
                "allowPublicRegistration": bool(allow_public_registration),
                "allowPasswordLogin": bool(allow_password_login),
            },
            ensure_ascii=False,
        )
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    return f"""<!DOCTYPE html>
<html lang="zh-CN" data-theme="auto" data-aui-hash>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, minimum-scale=1.0, user-scalable=no, viewport-fit=cover">
<title>{safe_title} · 管理后台</title>
<meta name="theme-color" content="#f2f2f7" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#000000" media="(prefers-color-scheme: dark)">
<script>try{{var t=localStorage.getItem('aui_theme_mode');if(t==='light'||t==='dark')document.documentElement.setAttribute('data-theme',t);}}catch(e){{}}</script>
<link rel="stylesheet" href="/admin/assets/aui.bundle.css">
<style>
html, body {{
  touch-action: manipulation;
  -webkit-text-size-adjust: 100%;
  text-size-adjust: 100%;
  overscroll-behavior-x: none;
}}
button, a, input, select, textarea, label, .card, .dock, .modal-sheet, .table-wrap {{
  touch-action: manipulation;
}}
@media (max-width: 768px), (pointer: coarse) {{
  input, select, textarea, .form-control, .search-box input, .cmd-input-wrap input {{
    font-size: 16px !important;
  }}
}}
#modal-login {{
  align-items: center !important;
  justify-content: center !important;
  padding: max(20px, env(safe-area-inset-top, 20px)) 16px max(20px, env(safe-area-inset-bottom, 20px)) !important;
  overflow-y: auto;
}}
#modal-login .auth-modal-sheet {{
  max-width: 410px !important;
  width: 100% !important;
  border-radius: 22px !important;
  border-bottom: 1px solid var(--border) !important;
  padding: 26px 22px 24px !important;
  animation: auiSheetIn 0.24s var(--ease-spring) !important;
}}
#modal-login .sheet-grabber {{ display: none !important; }}
.auth-brand {{ display: flex; flex-direction: column; align-items: center; gap: 10px; margin-bottom: 18px; }}
.auth-logo {{
  width: 52px; height: 52px; border-radius: 16px;
  background: var(--accent-bg); color: var(--accent);
  display: inline-flex; align-items: center; justify-content: center;
}}
.auth-title {{ margin: 0; font-size: 20px; font-weight: 700; letter-spacing: -0.02em; }}
.auth-submit {{ width: 100%; justify-content: center; padding: 12px 16px; font-size: 15px; border-radius: 12px; }}
.auth-link-row {{ display: flex; justify-content: center; align-items: center; gap: 14px; flex-wrap: wrap; margin-top: 14px; }}
.auth-link {{ background: none; border: none; color: var(--accent); font-size: 13.5px; font-weight: 500; cursor: pointer; padding: 4px 6px; }}
.auth-link.sec {{ color: var(--text-sec); }}
.code-callout {{
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  flex-wrap: wrap; margin-bottom: 14px;
}}
.code-callout-right {{ display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
.kv-admin-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px;
}}
.kv-admin-grid .kv-panel {{ margin-bottom: 0; }}
.switch-row {{
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  padding: 14px 16px; border-radius: 14px; background: var(--card-sec);
  border: 1px solid var(--border);
}}
.switch-row-title {{ font-weight: 600; font-size: 14px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
.controls-actions {{
  display: flex; align-items: center; gap: 8px; flex-wrap: wrap; justify-content: space-between;
}}
.inline-reg-pill {{
  display: inline-flex; align-items: center; gap: 8px;
  padding: 5px 10px 5px 12px; border-radius: 999px;
  background: var(--card-sec); border: 1px solid var(--border);
  font-size: 13px; font-weight: 600; white-space: nowrap;
}}
.popover-item:disabled {{
  opacity: 0.4; cursor: not-allowed; pointer-events: none;
}}
.is-spinning svg {{
  animation: posterSpin 0.7s linear infinite;
}}
@keyframes posterSpin {{
  from {{ transform: rotate(0deg); }}
  to {{ transform: rotate(360deg); }}
}}
@media (max-width: 480px) {{
  .dock {{ padding: 0 4px; }}
  .dock-btn {{ min-width: 0; flex: 1; padding: 4px 2px; }}
  .dock-btn span {{ font-size: 10px; white-space: nowrap; }}
}}
</style>
</head>
<body>

<div class="toast-container" id="toast-container" role="status" aria-live="polite"></div>

<div class="container" id="app-shell" style="display:none;">
  <header class="header">
    <div class="header-left">
      <div class="date-badge">
        <span class="status-dot"></span>
        <span id="header-badge">{safe_title.upper()} · v{html.escape(version)}</span>
      </div>
      <h1 class="title" id="page-title">概览</h1>
    </div>
    <div class="header-actions">
      <button class="pill-btn" data-aui-cmd title="快捷命令 (⌘K)" aria-label="快捷命令">
        <svg class="aui-icon sm" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><line x1="16.65" y1="16.65" x2="21" y2="21"/></svg>
        <span class="pill-text">命令</span>
        <span class="kbd">⌘K</span>
      </button>
      <button class="pill-btn" onclick="cycleTheme()" title="切换主题" aria-label="切换主题">
        <span id="theme-icon">🌓</span>
        <span id="theme-label" class="pill-text">自动</span>
      </button>
      <button class="pill-btn" id="btn-refresh" onclick="refreshActivePage()" title="刷新" aria-label="刷新">
        <svg class="aui-icon sm" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>
        <span class="pill-text">刷新</span>
      </button>
      <button class="pill-btn" id="btn-logout" onclick="handleLogout()" title="退出登录" aria-label="退出登录">
        <svg class="aui-icon sm" viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>
        <span class="pill-text" id="me-pill">退出</span>
      </button>
    </div>
  </header>

  <!-- Page 1: Overview -->
  <main id="p-overview" class="page active">
    <div class="grid-4" id="ov-stats-top"></div>
    <div class="grid-4" id="ov-stats-bottom"></div>
    <div class="card">
      <div class="card-header">
        <div class="card-title">运行状态</div>
        <div class="header-action-wrap">
          <button class="pill-btn accent" onclick="openInviteModal()">
            <svg class="aui-icon sm" viewBox="0 0 24 24"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
            <span class="pill-text">生成邀请码</span>
          </button>
        </div>
      </div>
      <div class="kv-admin-grid" id="ov-runtime"></div>
    </div>
    <div class="bottom-spacer"></div>
  </main>

  <!-- Page 2: Users & Permissions -->
  <section id="p-users" class="page">
    <div class="sticky-toolbar">
      <div class="controls-bar">
        <div class="search-box" style="flex:1;min-width:0;">
          <svg class="aui-icon sm" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><line x1="16.65" y1="16.65" x2="21" y2="21"/></svg>
          <input type="text" id="user-search" placeholder="搜索用户名 / 展示名" oninput="renderUsersTable()">
        </div>
        <div class="segmented-control" id="user-filter-seg">
          <button class="segment-btn active" onclick="setUserFilter('all', this)">全部</button>
          <button class="segment-btn" onclick="setUserFilter('admin', this)">管理员</button>
          <button class="segment-btn" onclick="setUserFilter('disabled', this)">已停用</button>
        </div>
        <div class="controls-actions">
          <div class="inline-reg-pill">
            <span>开放注册</span>
            <label class="switch" aria-label="开放注册">
              <input type="checkbox" id="sw-open-reg-users" onchange="togglePublicRegistration(this.checked)">
              <span class="slider"></span>
            </label>
          </div>
          <button class="pill-btn accent" onclick="openInviteModal()">
            <svg class="aui-icon sm" viewBox="0 0 24 24"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
            <span class="pill-text">邀请用户</span>
          </button>
        </div>
      </div>
    </div>
    <div id="user-recover-banner"></div>
    <div class="card card-flush">
      <div class="table-wrap" id="users-table-wrap">
        <table>
          <thead>
            <tr>
              <th>用户</th>
              <th>角色</th>
              <th>状态</th>
              <th class="col-right">密钥 / 通行证 / 会话 / 设备</th>
              <th>最近活跃</th>
              <th class="col-right">操作</th>
            </tr>
          </thead>
          <tbody id="users-tbody"></tbody>
        </table>
      </div>
      <div id="users-empty" class="empty-state" style="display:none;">
        <div class="empty-state-title">暂无匹配用户</div>
      </div>
    </div>
    <div class="bottom-spacer"></div>
  </section>

  <!-- Page 3: Devices -->
  <section id="p-devices" class="page">
    <div class="sticky-toolbar">
      <div class="controls-bar">
        <div class="search-box" style="flex:1;min-width:0;">
          <svg class="aui-icon sm" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><line x1="16.65" y1="16.65" x2="21" y2="21"/></svg>
          <input type="text" id="dev-search" placeholder="搜索设备名 / 平台 / 版本" oninput="renderDevicesTable()">
        </div>
        <div class="segmented-control" id="dev-filter-seg">
          <button class="segment-btn active" onclick="setDevFilter('all', this)">全部</button>
          <button class="segment-btn" onclick="setDevFilter('active', this)">在线/可用</button>
          <button class="segment-btn" onclick="setDevFilter('muted', this)">已静音</button>
        </div>
        <button class="btn-secondary" onclick="pruneOfflineDevices()">清理离线设备</button>
      </div>
    </div>
    <div class="card card-flush">
      <div class="table-wrap" id="devices-table-wrap">
        <table>
          <thead>
            <tr>
              <th>设备</th>
              <th>状态</th>
              <th>版本</th>
              <th>APNs 转发</th>
              <th>最近心跳</th>
              <th>最近状态</th>
              <th class="col-right">操作</th>
            </tr>
          </thead>
          <tbody id="devices-tbody"></tbody>
        </table>
      </div>
      <div id="devices-empty" class="empty-state" style="display:none;">
        <div class="empty-state-title">暂无推送设备</div>
      </div>
    </div>
    <div class="val-sub" style="margin-top:10px;padding:0 4px;line-height:1.5;">
      说明：「已提交 APNs」仅表示 Apple 推送网关已受理请求，最终是否亮屏弹窗受设备专注模式、系统通知权限与网络状态影响；<code>critical</code> 紧急告警依赖系统 Critical Alerts 权限，未授权时自动降级。瞬时网络/5xx 失败将由 Outbox 自动退避重试（5s → 30s → 120s）。
    </div>
    <div class="bottom-spacer"></div>
  </section>

  <!-- Page 4: Active Sessions -->
  <section id="p-sessions" class="page">
    <div class="sticky-toolbar">
      <div class="controls-bar" style="justify-content:space-between;">
        <div id="sessions-summary" class="val-sub" style="font-size:13px;">全站活跃会话</div>
        <div style="display:flex;align-items:center;gap:8px;">
          <div class="segmented-control" id="sess-filter-seg">
            <button class="segment-btn active" onclick="setSessFilter('all', this)">全部账号</button>
            <button class="segment-btn" onclick="setSessFilter('mine', this)">仅当前账号</button>
          </div>
          <button class="btn-secondary" onclick="cleanupDupSessions()">清理重复会话</button>
        </div>
      </div>
    </div>
    <div class="card card-flush">
      <div class="table-wrap" id="sessions-table-wrap">
        <table>
          <thead>
            <tr>
              <th>账号</th>
              <th>设备</th>
              <th>来源 IP</th>
              <th>最近活跃</th>
              <th>到期时间</th>
              <th class="col-right">操作</th>
            </tr>
          </thead>
          <tbody id="sessions-tbody"></tbody>
        </table>
      </div>
      <div id="sessions-empty" class="empty-state" style="display:none;">
        <div class="empty-state-title">暂无活跃会话</div>
      </div>
    </div>
    <div class="bottom-spacer"></div>
  </section>

  <!-- Page 5: Invites -->
  <section id="p-invites" class="page">
    <div id="invite-code-banner"></div>
    <div class="card card-flush">
      <div class="table-toolbar">
        <div class="table-toolbar-summary" id="invites-summary">有效邀请码</div>
        <button class="pill-btn accent" onclick="openInviteModal()">
          <svg class="aui-icon sm" viewBox="0 0 24 24"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
          <span class="pill-text">生成邀请码</span>
        </button>
      </div>
      <div class="table-wrap" id="invites-table-wrap">
        <table>
          <thead>
            <tr>
              <th>角色</th>
              <th>类型</th>
              <th>备注</th>
              <th>过期时间</th>
              <th class="col-right">操作</th>
            </tr>
          </thead>
          <tbody id="invites-tbody"></tbody>
        </table>
      </div>
      <div id="invites-empty" class="empty-state" style="display:none;">
        <div class="empty-state-title">暂无有效邀请码</div>
        <button class="pill-btn accent" onclick="openInviteModal()">生成邀请码</button>
      </div>
    </div>
    <div class="bottom-spacer"></div>
  </section>

  <!-- Page 6: Push Keys -->
  <section id="p-keys" class="page">
    <div id="key-new-banner"></div>
    <div class="card card-flush">
      <div class="table-toolbar">
        <div class="table-toolbar-summary" id="keys-summary">我的推送密钥</div>
        <button class="pill-btn accent" onclick="openKeyModal()">
          <svg class="aui-icon sm" viewBox="0 0 24 24"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
          <span class="pill-text">新建密钥</span>
        </button>
      </div>
      <div class="table-wrap" id="keys-table-wrap">
        <table>
          <thead>
            <tr>
              <th>名称</th>
              <th>密钥</th>
              <th>频道范围</th>
              <th>最近使用</th>
              <th class="col-right">操作</th>
            </tr>
          </thead>
          <tbody id="keys-tbody"></tbody>
        </table>
      </div>
      <div id="keys-empty" class="empty-state" style="display:none;">
        <div class="empty-state-title">暂无推送密钥</div>
      </div>
    </div>
    <div class="bottom-spacer"></div>
  </section>
</div>

<!-- Floating Glass Dock -->
<nav class="dock" id="main-dock" aria-label="主导航" style="display:none;">
  <button class="dock-btn active" data-page="p-overview" onclick="navTo('p-overview', '概览', this)">
    <svg class="aui-icon" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="9" rx="2"/><rect x="14" y="3" width="7" height="5" rx="2"/><rect x="14" y="12" width="7" height="9" rx="2"/><rect x="3" y="16" width="7" height="5" rx="2"/></svg>
    <span>概览</span>
  </button>
  <button class="dock-btn" data-page="p-users" onclick="navTo('p-users', '用户与权限', this)">
    <svg class="aui-icon" viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>
    <span>用户</span>
  </button>
  <button class="dock-btn" data-page="p-devices" onclick="navTo('p-devices', '设备', this)">
    <svg class="aui-icon" viewBox="0 0 24 24"><rect x="5" y="2" width="14" height="20" rx="3"/><line x1="12" y1="18" x2="12.01" y2="18"/></svg>
    <span>设备</span>
  </button>
  <button class="dock-btn" data-page="p-sessions" onclick="navTo('p-sessions', '活跃会话', this)">
    <svg class="aui-icon" viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
    <span>会话</span>
  </button>
  <button class="dock-btn" data-page="p-invites" onclick="navTo('p-invites', '邀请码', this)">
    <svg class="aui-icon" viewBox="0 0 24 24"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg>
    <span>邀请</span>
  </button>
  <button class="dock-btn" data-page="p-keys" onclick="navTo('p-keys', '推送密钥', this)">
    <svg class="aui-icon" viewBox="0 0 24 24"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>
    <span>密钥</span>
  </button>
</nav>

<!-- Forced Passkey Login Modal -->
<div class="modal-overlay forced-login" id="modal-login">
  <div class="modal-sheet auth-modal-sheet">
    <div class="auth-brand">
      <div class="auth-logo">
        <svg class="aui-icon lg" viewBox="0 0 24 24"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>
      </div>
      <h1 class="auth-title">{safe_title} 管理后台</h1>
    </div>
    <div id="apane-login">
      <button class="pill-btn accent auth-submit" id="btn-pk-login" type="button">使用面容 / 触控 ID 登录</button>
      <div id="admin-pwd-box" style="display:none;margin-top:14px;padding-top:14px;border-top:1px solid var(--hairline, rgba(128,128,128,0.18));">
        <div class="form-group"><label class="form-label">用户名</label><input class="form-control" id="adm-pwd-user" placeholder="管理员用户名" autocomplete="username"></div>
        <div class="form-group"><label class="form-label">密码</label><input class="form-control" id="adm-pwd-pass" type="password" placeholder="输入登录密码" autocomplete="current-password"></div>
        <button class="pill-btn accent auth-submit" id="btn-pwd-login" type="button">使用密码登录</button>
      </div>
      <div class="auth-link-row">
        <button class="auth-link" id="btn-toggle-admin-pwd" style="display:none;" type="button">使用用户名密码登录</button>
        <button class="auth-link" id="btn-go-admin-open-reg" style="display:none;" type="button">新用户？创建通行密钥</button>
        <button class="auth-link sec" id="btn-go-admin-invite" type="button">使用邀请码注册</button>
      </div>
    </div>
    <div id="apane-reg" style="display:none;">
      <div class="form-group" id="reg-invite-group"><label class="form-label">邀请码</label><input class="form-control mono" id="reg-invite" placeholder="pinv_..." autocomplete="off"></div>
      <div class="form-group"><label class="form-label" id="reg-user-label">管理员用户名</label><input class="form-control" id="reg-user" placeholder="例如：admin" autocomplete="username"></div>
      <div class="form-group"><label class="form-label">密钥备注</label><input class="form-control" id="reg-name" placeholder="例如：MacBook Safari" autocomplete="off"></div>
      <button class="pill-btn accent auth-submit" id="btn-pk-reg" type="button">创建通行密钥并进入后台</button>
      <div class="auth-link-row">
        <button class="auth-link sec" id="btn-reg-invite-toggle" style="display:none;" type="button">使用邀请码</button>
        <button class="auth-link" id="btn-back-admin-login" style="display:none;" type="button">返回通行密钥登录</button>
      </div>
    </div>
    <div class="form-error" id="auth-err" style="text-align:center;margin-top:12px;"></div>
  </div>
</div>

<!-- Modal: Create Invite -->
<div class="modal-overlay" id="modal-invite">
  <div class="modal-sheet">
    <div class="sheet-grabber" aria-hidden="true"></div>
    <div class="modal-header">
      <h3 class="modal-title">生成邀请码</h3>
      <button class="modal-close" data-aui-close-modal="modal-invite" aria-label="关闭">✕</button>
    </div>
    <div class="modal-body">
      <div class="form-group">
        <label class="form-label">账号角色</label>
        <div class="segmented-control" style="width:100%;">
          <button class="segment-btn active" style="flex:1;" onclick="setNewInviteRole('member', this)">成员</button>
          <button class="segment-btn" style="flex:1;" onclick="setNewInviteRole('admin', this)">管理员</button>
        </div>
      </div>
      <div class="form-group">
        <label class="form-label">有效期</label>
        <select class="form-control" id="m-inv-ttl">
          <option value="900">15 分钟</option>
          <option value="3600">1 小时</option>
          <option value="86400">24 小时</option>
        </select>
      </div>
      <div class="form-group">
        <label class="form-label">备注</label>
        <input class="form-control" id="m-inv-note" placeholder="可选，例如：团队成员">
      </div>
    </div>
    <div class="modal-footer">
      <button class="pill-btn" data-aui-close-modal="modal-invite">取消</button>
      <button class="pill-btn accent" onclick="submitCreateInvite()">生成</button>
    </div>
  </div>
</div>

<!-- Modal: Create Push Key -->
<div class="modal-overlay" id="modal-key">
  <div class="modal-sheet">
    <div class="sheet-grabber" aria-hidden="true"></div>
    <div class="modal-header">
      <h3 class="modal-title">新建推送密钥</h3>
      <button class="modal-close" data-aui-close-modal="modal-key" aria-label="关闭">✕</button>
    </div>
    <div class="modal-body">
      <div class="form-group">
        <label class="form-label">密钥名称</label>
        <input class="form-control" id="m-key-name" placeholder="例如：告警推送专线">
      </div>
      <div class="form-group">
        <label class="form-label">限定频道</label>
        <input class="form-control mono" id="m-key-scope" placeholder="留空表示全部频道">
      </div>
    </div>
    <div class="modal-footer">
      <button class="pill-btn" data-aui-close-modal="modal-key">取消</button>
      <button class="pill-btn accent" onclick="submitCreateKey()">创建</button>
    </div>
  </div>
</div>

<!-- Shared Frosted Context Popover Menu -->
<div class="popover-menu" id="row-popover"></div>

<script src="/admin/assets/aui.bundle.js"></script>
<script>
const CFG = {cfg};
const $ = id => document.getElementById(id);
let activePage = 'p-overview';
let currentUser = null;
let currentSessionId = '';
let accessToken = sessionStorage.getItem('poster_admin_at') || '';
let refreshToken = sessionStorage.getItem('poster_admin_rt') || '';
let usersCache = [];
let devicesCache = [];
let userFilter = 'all';
let devFilter = 'all';
let newInviteRole = 'member';
let openRegistration = !!CFG.allowPublicRegistration;
let showOptionalAdminInvite = false;

// 禁用 iOS Safari / 移动端双指捏合缩放与双击放大
(function lockMobileZoom() {{
  const block = e => {{ e.preventDefault(); }};
  document.addEventListener('gesturestart', block, {{ passive: false }});
  document.addEventListener('gesturechange', block, {{ passive: false }});
  document.addEventListener('gestureend', block, {{ passive: false }});
  document.addEventListener('touchstart', e => {{
    if (e.touches && e.touches.length > 1) e.preventDefault();
  }}, {{ passive: false }});
  document.addEventListener('touchmove', e => {{
    if (e.touches && e.touches.length > 1) e.preventDefault();
  }}, {{ passive: false }});
  let lastTapAt = 0;
  const interactiveSel = 'button,a,input,select,textarea,label,[role="button"],.copy-chip,.switch,.popover-item,.dock-btn,.segment-btn,.pill-btn,.action-btn,.icon-btn';
  document.addEventListener('touchend', e => {{
    const now = Date.now();
    if (now - lastTapAt <= 300 && !(e.target && e.target.closest && e.target.closest(interactiveSel))) {{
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
const pad2 = n => String(n).padStart(2, '0');
const encodeJsAttr = s => encodeURIComponent(String(s ?? '')).replace(/'/g, '%27');
function getAdminDeviceId() {{
  try {{
    let did = localStorage.getItem('poster_admin_did') || '';
    if (!did || !did.startsWith('web_')) {{
      const rand = (window.crypto && crypto.randomUUID)
        ? crypto.randomUUID().replace(/-/g, '')
        : (Math.random().toString(36).slice(2) + Date.now().toString(36));
      did = 'web_' + rand.slice(0, 24);
      localStorage.setItem('poster_admin_did', did);
    }}
    return did;
  }} catch (_) {{
    return '';
  }}
}}
function formatLocalDateTime(ts) {{
  if (ts === null || ts === undefined || ts === '' || ts === 0 || ts === '0') return '';
  let d;
  if (typeof ts === 'number' || (typeof ts === 'string' && /^\\d+(\\.\\d+)?$/.test(ts.trim()))) {{
    const num = Number(ts);
    if (!Number.isFinite(num) || num <= 0) return '';
    d = new Date(num < 1e12 ? num * 1000 : num);
  }} else {{
    d = new Date(ts);
  }}
  if (Number.isNaN(d.getTime())) return '';
  return `${{d.getFullYear()}}-${{pad2(d.getMonth() + 1)}}-${{pad2(d.getDate())}} ${{pad2(d.getHours())}}:${{pad2(d.getMinutes())}}:${{pad2(d.getSeconds())}}`;
}}
const timeCell = ts => {{
  const formatted = formatLocalDateTime(ts);
  return formatted ? formatTimeStack(formatted) : '<span class="val-sub">—</span>';
}};
const INVITE_PURPOSE_LABEL = {{
  invite_member: '成员邀请',
  bootstrap_admin: '管理员初始化',
  recover_user: '账号恢复',
}};
const AUTH_MODE_LABEL = {{
  passkey_only: '通行密钥',
  legacy: '兼容模式',
}};
const APNS_ENV_LABEL = {{
  production: '生产环境',
  sandbox: '沙盒环境',
}};

async function api(method, path, body, retry = true) {{
  const headers = {{}};
  if (accessToken) headers['Authorization'] = 'Bearer ' + accessToken;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, {{
    method, headers, credentials: 'same-origin',
    body: body !== undefined ? JSON.stringify(body) : undefined,
  }});
  if (res.status === 401 && retry && refreshToken) {{
    const rr = await fetch('/api/app/auth/refresh', {{
      method: 'POST',
      headers: {{'Content-Type': 'application/json'}},
      body: JSON.stringify({{refresh_token: refreshToken}}),
    }});
    if (rr.ok) {{
      const rb = await rr.json();
      accessToken = rb.access_token || '';
      refreshToken = rb.refresh_token || '';
      sessionStorage.setItem('poster_admin_at', accessToken);
      sessionStorage.setItem('poster_admin_rt', refreshToken);
      return api(method, path, body, false);
    }}
  }}
  const data = await res.json().catch(() => ({{}}));
  if (!res.ok) {{
    const err = new Error(data.message || data.error || ('HTTP ' + res.status));
    err.status = res.status;
    throw err;
  }}
  return data;
}}

let adminAutoLoginTried = false;
let allowPasswordLogin = !!CFG.allowPasswordLogin;
let showAdminPwdForm = false;
function syncAuthModalState() {{
  const isBootstrap = !CFG.hasUsers;
  const canDirectReg = isBootstrap || !!CFG.allowPublicRegistration;
  const showInvite = !canDirectReg || showOptionalAdminInvite;
  const canPwdLogin = !isBootstrap && !!CFG.allowPasswordLogin;
  $('btn-toggle-admin-pwd').style.display = canPwdLogin ? '' : 'none';
  $('btn-toggle-admin-pwd').textContent = showAdminPwdForm ? '收起密码登录' : '使用用户名密码登录';
  $('admin-pwd-box').style.display = (canPwdLogin && showAdminPwdForm) ? '' : 'none';
  $('btn-go-admin-open-reg').style.display = (!isBootstrap && CFG.allowPublicRegistration) ? '' : 'none';
  $('btn-go-admin-invite').textContent = CFG.allowPublicRegistration ? '邀请码 / 恢复码' : '使用邀请码注册';
  $('reg-invite-group').style.display = showInvite ? '' : 'none';
  $('btn-reg-invite-toggle').style.display = (canDirectReg && !isBootstrap && !showOptionalAdminInvite) ? '' : 'none';
  $('btn-back-admin-login').style.display = isBootstrap ? 'none' : '';
  $('reg-user-label').textContent = isBootstrap ? '管理员用户名' : '用户名';
  $('reg-user').placeholder = isBootstrap ? '例如：admin' : '例如：alice';
  $('btn-pk-reg').textContent = isBootstrap ? '创建首个管理员通行密钥' : '创建通行密钥并登录';
}}
$('btn-go-admin-open-reg').onclick = () => {{
  showOptionalAdminInvite = false;
  setAuthTab('reg');
  $('reg-user').focus();
}};
$('btn-go-admin-invite').onclick = () => {{
  showOptionalAdminInvite = true;
  setAuthTab('reg');
  $('reg-invite').focus();
}};
$('btn-reg-invite-toggle').onclick = () => {{
  showOptionalAdminInvite = true;
  syncAuthModalState();
  $('reg-invite').focus();
}};
$('btn-back-admin-login').onclick = () => {{
  setAuthTab('login');
}};
function setAuthTab(mode) {{
  const isReg = mode === 'reg';
  syncAuthModalState();
  $('apane-login').style.display = isReg ? 'none' : '';
  $('apane-reg').style.display = isReg ? '' : 'none';
  setAuthErr('');
}}
function setAuthErr(msg) {{
  const el = $('auth-err');
  el.textContent = msg || '';
  el.classList.toggle('active', !!msg);
}}
function showLoginGate(tab, autoPrompt = false) {{
  $('app-shell').style.display = 'none';
  $('main-dock').style.display = 'none';
  openModal('modal-login');
  const nextTab = tab || (CFG.hasUsers ? 'login' : 'reg');
  setAuthTab(nextTab);
  if (autoPrompt && nextTab === 'login' && CFG.hasUsers && !adminAutoLoginTried) {{
    adminAutoLoginTried = true;
    setTimeout(() => runAdminPasskeyLogin(true), 160);
  }}
}}
function enterConsole() {{
  closeModal('modal-login');
  $('app-shell').style.display = '';
  $('main-dock').style.display = '';
  $('me-pill').textContent = currentUser ? ('@' + currentUser.username) : '退出';
  AUI.refreshSegmentedControls();
  loadPageData(activePage);
}}

function formatAdminPasskeyError(e, isLogin) {{
  const name = (e && e.name) ? String(e.name) : '';
  const msg = (e && e.message) ? String(e.message) : '';
  if (name === 'InvalidStateError' || /invalid state/i.test(msg)) {{
    return '当前设备 / 钥匙串已存在此账号的通行密钥，无需重复绑定；如需添加备用密钥请使用硬件安全密钥或另一台设备。';
  }}
  if (name === 'NotAllowedError') {{
    return isLogin ? '已取消登录或认证超时' : '已取消通行密钥创建或操作超时';
  }}
  return msg || (isLogin ? '认证已取消' : '注册已取消');
}}

async function runAdminPasskeyLogin(isAuto) {{
  if (!window.PublicKeyCredential) {{
    if (!isAuto) setAuthErr('当前浏览器不支持通行密钥');
    return;
  }}
  if ($('btn-pk-login').disabled) return;
  $('btn-pk-login').disabled = true; setAuthErr('');
  try {{
    const opt = await api('POST', '/api/app/auth/passkey/login/options', {{}}, false);
    const pub = opt.publicKey;
    pub.challenge = b64ToBuf(pub.challenge);
    if (pub.allowCredentials) pub.allowCredentials = pub.allowCredentials.map(c => ({{...c, id: b64ToBuf(c.id)}}));
    const cred = await navigator.credentials.get({{publicKey: pub}});
    const bundle = await api('POST', '/api/app/auth/passkey/login/verify', {{
      challenge_id: opt.challenge_id,
      device_name: 'Web 管理后台',
      device_id: getAdminDeviceId(),
      credential: {{
        id: cred.id, rawId: bufToB64(cred.rawId), type: cred.type,
        response: {{
          clientDataJSON: bufToB64(cred.response.clientDataJSON),
          authenticatorData: bufToB64(cred.response.authenticatorData),
          signature: bufToB64(cred.response.signature),
          userHandle: cred.response.userHandle ? bufToB64(cred.response.userHandle) : ''
        }}
      }}
    }}, false);
    if (bundle.user && bundle.user.role !== 'admin') throw new Error('仅管理员账号可进入后台');
    accessToken = bundle.access_token || '';
    refreshToken = bundle.refresh_token || '';
    currentSessionId = bundle.session_id || (bundle.user && bundle.user.session_id) || '';
    sessionStorage.setItem('poster_admin_at', accessToken);
    sessionStorage.setItem('poster_admin_rt', refreshToken);
    currentUser = bundle.user;
    enterConsole();
    showToast('已通过通行密钥登录', {{type: 'success'}});
  }} catch (e) {{
    if (!isAuto) setAuthErr(formatAdminPasskeyError(e, true));
  }} finally {{
    $('btn-pk-login').disabled = false;
  }}
}}
$('btn-pk-login').onclick = () => runAdminPasskeyLogin(false);
$('btn-toggle-admin-pwd').onclick = () => {{
  showAdminPwdForm = !showAdminPwdForm;
  syncAuthModalState();
  setAuthErr('');
  if (showAdminPwdForm) $('adm-pwd-user').focus();
}};
$('btn-pwd-login').onclick = async () => {{
  const username = $('adm-pwd-user').value.trim();
  const password = $('adm-pwd-pass').value;
  if (!username || !password) return setAuthErr('请输入用户名和密码');
  $('btn-pwd-login').disabled = true; setAuthErr('');
  try {{
    const bundle = await api('POST', '/api/app/auth/password/login', {{
      username,
      password,
      device_name: 'Web 管理后台',
      device_id: getAdminDeviceId(),
      set_cookie: true,
    }}, false);
    if (bundle.user && bundle.user.role !== 'admin') throw new Error('仅管理员账号可进入后台');
    accessToken = bundle.access_token || '';
    refreshToken = bundle.refresh_token || '';
    currentSessionId = bundle.session_id || (bundle.user && bundle.user.session_id) || '';
    sessionStorage.setItem('poster_admin_at', accessToken);
    sessionStorage.setItem('poster_admin_rt', refreshToken);
    currentUser = bundle.user;
    $('adm-pwd-pass').value = '';
    enterConsole();
    showToast('已通过密码登录', {{type: 'success'}});
  }} catch (e) {{
    setAuthErr(e.message || '登录失败');
  }} finally {{
    $('btn-pwd-login').disabled = false;
  }}
}};

$('btn-pk-reg').onclick = async () => {{
  if (!window.PublicKeyCredential) return setAuthErr('当前浏览器不支持通行密钥');
  const canDirectReg = !CFG.hasUsers || !!CFG.allowPublicRegistration;
  const invite = $('reg-invite').value.trim();
  const username = $('reg-user').value.trim();
  const name = $('reg-name').value.trim() || 'Web 管理后台';
  if (!canDirectReg && !invite) return setAuthErr('请输入邀请码');
  if (!invite && !username) return setAuthErr('请输入用户名');
  $('btn-pk-reg').disabled = true; setAuthErr('');
  try {{
    const optBody = {{ flow: 'signup', username, display_name: username, ...(invite ? {{ invite_code: invite }} : {{}}) }};
    const opt = await api('POST', '/api/app/auth/passkey/register/options', optBody, false);
    const pub = opt.publicKey;
    pub.challenge = b64ToBuf(pub.challenge);
    pub.user.id = b64ToBuf(pub.user.id);
    if (pub.excludeCredentials) pub.excludeCredentials = pub.excludeCredentials.map(c => ({{...c, id: b64ToBuf(c.id)}}));
    const cred = await navigator.credentials.create({{publicKey: pub}});
    const transports = cred.response.getTransports ? cred.response.getTransports() : ['internal'];
    const bundle = await api('POST', '/api/app/auth/passkey/register/verify', {{
      challenge_id: opt.challenge_id, name, device_name: name, device_id: getAdminDeviceId(),
      credential: {{
        id: cred.id, rawId: bufToB64(cred.rawId), type: cred.type, transports,
        response: {{
          clientDataJSON: bufToB64(cred.response.clientDataJSON),
          attestationObject: bufToB64(cred.response.attestationObject)
        }}
      }}
    }}, false);
    CFG.hasUsers = true;
    if (bundle.user && bundle.user.role !== 'admin') {{
      setAuthErr('通行密钥账号已创建，可在 Poster App 登录（管理后台仅限管理员）');
      return;
    }}
    accessToken = bundle.access_token || '';
    refreshToken = bundle.refresh_token || '';
    currentSessionId = bundle.session_id || (bundle.user && bundle.user.session_id) || '';
    sessionStorage.setItem('poster_admin_at', accessToken);
    sessionStorage.setItem('poster_admin_rt', refreshToken);
    currentUser = bundle.user;
    enterConsole();
    showToast('管理员通行密钥已创建', {{type: 'success'}});
  }} catch (e) {{
    setAuthErr(formatAdminPasskeyError(e, false));
  }} finally {{
    $('btn-pk-reg').disabled = false;
  }}
}};

async function handleLogout() {{
  const ok = await auiConfirm('退出当前管理后台会话？', {{title: '退出登录', confirmText: '退出', cancelText: '取消', danger: true}});
  if (!ok) return;
  try {{ await api('POST', '/api/app/auth/logout', {{}}); }} catch (_) {{}}
  accessToken = ''; refreshToken = ''; currentUser = null; currentSessionId = '';
  sessionStorage.removeItem('poster_admin_at');
  sessionStorage.removeItem('poster_admin_rt');
  showLoginGate('login');
}}

function navTo(pageId, title, btnEl) {{
  activePage = pageId;
  switchPage(pageId, title, btnEl);
}}
function refreshActivePage() {{ loadPageData(activePage); }}

window.addEventListener('aui:pagechange', e => {{
  const pid = e && e.detail && e.detail.pageId;
  if (pid) {{
    activePage = pid;
    if ($('app-shell') && $('app-shell').style.display !== 'none') {{
      loadPageData(pid);
    }}
  }}
}});

async function loadPageData(pageId) {{
  const refBtn = $('btn-refresh');
  if (refBtn) refBtn.classList.add('is-spinning');
  try {{
    if (pageId === 'p-overview') await loadOverview();
    else if (pageId === 'p-users') await loadUsers();
    else if (pageId === 'p-devices') await loadDevices();
    else if (pageId === 'p-sessions') await loadSessions();
    else if (pageId === 'p-invites') await loadInvites();
    else if (pageId === 'p-keys') await loadKeys();
  }} catch (e) {{
    if (e && (e.status === 401 || e.status === 403)) {{
      showLoginGate('login');
      setAuthErr(e.message);
      return;
    }}
    showToast((e && e.message) || '加载失败', {{type: 'danger'}});
  }} finally {{
    if (refBtn) refBtn.classList.remove('is-spinning');
  }}
}}

function syncOpenRegSwitches(enabled) {{
  openRegistration = !!enabled;
  CFG.allowPublicRegistration = openRegistration;
  const swU = $('sw-open-reg-users');
  if (swU) swU.checked = openRegistration;
  const swO = $('sw-open-reg-ov');
  if (swO) swO.checked = openRegistration;
  const tagO = $('tag-open-reg-ov');
  if (tagO) {{
    tagO.className = 'tag ' + (openRegistration ? 'success' : 'neutral');
    tagO.textContent = openRegistration ? '已开放' : '仅限邀请';
  }}
}}

async function togglePublicRegistration(enabled) {{
  try {{
    const res = await api('PATCH', '/api/admin/settings', {{ allow_public_registration: !!enabled }});
    syncOpenRegSwitches(!!res.allow_public_registration);
    showToast(openRegistration ? '已开放任何人自主注册' : '已关闭开放注册（仅限邀请码）', {{type: 'success'}});
  }} catch (e) {{
    syncOpenRegSwitches(openRegistration);
    showToast(e.message, {{type: 'danger'}});
  }}
}}

function syncPasswordLoginSwitches(val) {{
  allowPasswordLogin = !!val;
  CFG.allowPasswordLogin = allowPasswordLogin;
  const swP = $('sw-pwd-login-ov');
  if (swP) swP.checked = allowPasswordLogin;
  const tagP = $('tag-pwd-login-ov');
  if (tagP) {{
    tagP.className = 'tag ' + (allowPasswordLogin ? 'success' : 'neutral');
    tagP.textContent = allowPasswordLogin ? '已开启' : '已关闭';
  }}
}}

async function togglePasswordLogin(enabled) {{
  try {{
    const res = await api('PATCH', '/api/admin/settings', {{ allow_password_login: !!enabled }});
    syncPasswordLoginSwitches(!!res.allow_password_login);
    showToast(allowPasswordLogin ? '已开启用户名密码登录' : '已关闭用户名密码登录（仅限通行密钥）', {{type: 'success'}});
  }} catch (e) {{
    syncPasswordLoginSwitches(allowPasswordLogin);
    showToast(e.message, {{type: 'danger'}});
  }}
}}

async function loadOverview() {{
  const data = await api('GET', '/api/admin/overview');
  const s = data.stats;
  openRegistration = !!data.allow_public_registration;
  allowPasswordLogin = !!data.allow_password_login;
  $('ov-stats-top').innerHTML = `
    <div class="card interactive" role="button" tabindex="0" onclick="navTo('p-users','用户与权限')" onkeydown="if(event.key==='Enter'||event.key===' '){{event.preventDefault();navTo('p-users','用户与权限');}}">
      <div class="val-sub" style="color:var(--accent);">● 活跃用户</div>
      <div class="val-big" style="color:var(--accent);">${{s.users_active}}</div>
      <div class="val-sub">共 ${{s.users_total}} 位 · ${{s.admins_active}} 管理员</div>
    </div>
    <div class="card interactive" role="button" tabindex="0" onclick="navTo('p-sessions','活跃会话')" onkeydown="if(event.key==='Enter'||event.key===' '){{event.preventDefault();navTo('p-sessions','活跃会话');}}">
      <div class="val-sub" style="color:var(--success);">● 活跃会话</div>
      <div class="val-big" style="color:var(--success);">${{s.sessions_active}}</div>
      <div class="val-sub">${{s.passkeys_total}} 把通行密钥</div>
    </div>
    <div class="card interactive" role="button" tabindex="0" onclick="navTo('p-devices','设备')" onkeydown="if(event.key==='Enter'||event.key===' '){{event.preventDefault();navTo('p-devices','设备');}}">
      <div class="val-sub" style="color:var(--purple);">● 推送设备</div>
      <div class="val-big" style="color:var(--purple);">${{s.devices_active}}</div>
      <div class="val-sub">${{s.keys_total}} 把发件密钥</div>
    </div>
    <div class="card interactive" role="button" tabindex="0" onclick="navTo('p-invites','邀请码')" onkeydown="if(event.key==='Enter'||event.key===' '){{event.preventDefault();navTo('p-invites','邀请码');}}">
      <div class="val-sub" style="color:var(--warning);">● 有效邀请码</div>
      <div class="val-big" style="color:var(--warning);">${{s.invites_active}}</div>
      <div class="val-sub">${{s.channels_total}} 个频道</div>
    </div>`;
  const authLabel = AUTH_MODE_LABEL[data.auth_mode] || data.auth_mode;
  const apnsLabel = data.apns.configured ? (APNS_ENV_LABEL[data.apns.default_env] || data.apns.default_env) : '未配置';
  $('ov-stats-bottom').innerHTML = `
    <div class="card"><div class="val-sub">收件箱消息</div><div class="val-big">${{s.messages_total}}</div></div>
    <div class="card"><div class="val-sub">实时卡</div><div class="val-big">${{s.live_cards_total}}</div></div>
    <div class="card"><div class="val-sub">认证模式</div><div class="val-big" style="font-size:20px;color:var(--accent);">${{escapeHtml(authLabel)}}</div></div>
    <div class="card"><div class="val-sub">APNs 通道</div><div class="val-big" style="font-size:20px;color:${{data.apns.configured?'var(--success)':'var(--warning)'}};">${{escapeHtml(apnsLabel)}}</div></div>`;
  $('ov-runtime').innerHTML = `
    <div class="switch-row">
      <div class="switch-row-title">
        <span>开放自主注册</span>
        <span id="tag-open-reg-ov" class="tag ${{openRegistration ? 'success' : 'neutral'}}">${{openRegistration ? '已开放' : '仅限邀请'}}</span>
      </div>
      <label class="switch" aria-label="开放自主注册">
        <input type="checkbox" id="sw-open-reg-ov" ${{openRegistration ? 'checked' : ''}} onchange="togglePublicRegistration(this.checked)">
        <span class="slider"></span>
      </label>
    </div>
    <div class="switch-row">
      <div class="switch-row-title">
        <span>用户名密码登录</span>
        <span id="tag-pwd-login-ov" class="tag ${{allowPasswordLogin ? 'success' : 'neutral'}}">${{allowPasswordLogin ? '已开启' : '已关闭'}}</span>
      </div>
      <label class="switch" aria-label="用户名密码登录">
        <input type="checkbox" id="sw-pwd-login-ov" ${{allowPasswordLogin ? 'checked' : ''}} onchange="togglePasswordLogin(this.checked)">
        <span class="slider"></span>
      </label>
    </div>
    <div class="kv-panel"><div class="kv-label">Passkey RP ID</div><div class="kv-value mono">${{escapeHtml(data.rp_id)}}</div></div>
    <div class="kv-panel"><div class="kv-label">AASA App IDs</div><div class="kv-value mono">${{data.apple_app_ids.length ? escapeHtml(data.apple_app_ids.join(', ')) : '未配置'}}</div></div>`;
  syncOpenRegSwitches(openRegistration);
  syncPasswordLoginSwitches(allowPasswordLogin);
}}

// --- Users ---
async function loadUsers() {{
  const [data, st] = await Promise.all([api('GET', '/api/admin/users'), api('GET', '/api/admin/settings')]);
  usersCache = data.items || [];
  syncOpenRegSwitches(!!st.allow_public_registration);
  syncPasswordLoginSwitches(!!st.allow_password_login);
  renderUsersTable();
}}
function setUserFilter(f, btn) {{
  userFilter = f;
  switchSubView('.noop', 'none', btn);
  renderUsersTable();
}}
function renderUsersTable() {{
  const q = ($('user-search')?.value || '').trim().toLowerCase();
  const list = usersCache.filter(u => {{
    if (userFilter === 'admin' && u.role !== 'admin') return false;
    if (userFilter === 'disabled' && u.status !== 'disabled') return false;
    if (q && !(u.username.toLowerCase().includes(q) || u.display_name.toLowerCase().includes(q))) return false;
    return true;
  }});
  $('users-table-wrap').style.display = list.length ? '' : 'none';
  $('users-empty').style.display = list.length ? 'none' : 'flex';
  $('users-tbody').innerHTML = list.map(u => {{
    const isSelf = currentUser && currentUser.id === u.id;
    return `<tr>
      <td>
        <div style="font-weight:600;">${{escapeHtml(u.display_name)}}</div>
        <div class="geo-subline mono">@${{escapeHtml(u.username)}}</div>
      </td>
      <td><span class="tag ${{u.role==='admin'?'accent':'neutral'}}">${{u.role==='admin'?'管理员':'成员'}}</span></td>
      <td><span class="tag ${{u.status==='active'?'success':'danger'}}">${{u.status==='active'?'● 正常':'已停用'}}</span></td>
      <td class="col-right mono tabular">${{u.key_count}} / ${{u.passkey_count}} / ${{u.active_session_count}} / ${{u.device_count}}</td>
      <td>${{timeCell(u.last_active_at)}}</td>
      <td class="col-right">
        <div class="cell-actions" style="justify-content:flex-end;">
          <button class="action-btn" onclick="issueUserRecover(${{u.id}})">恢复码</button>
          <button class="icon-btn" onclick="openUserMenu(event,this,${{u.id}},${{isSelf}})" aria-label="更多操作">⋯</button>
        </div>
      </td>
    </tr>`;
  }}).join('');
}}
function openUserMenu(ev, trigger, uid, isSelf) {{
  if (ev) ev.stopPropagation();
  const u = usersCache.find(x => x.id === uid);
  if (!u) return;
  const menu = $('row-popover');
  const nextRole = u.role === 'admin' ? 'member' : 'admin';
  const nextStatus = u.status === 'active' ? 'disabled' : 'active';
  menu.innerHTML = `
    <button class="popover-item" ${{isSelf?'disabled':''}} onclick="closePopovers();updateUser(${{u.id}},{{role:'${{nextRole}}'}})">${{u.role==='admin'?'降级为成员':'设为管理员'}}</button>
    <button class="popover-item ${{nextStatus==='disabled'?'danger':''}}" ${{isSelf?'disabled':''}} onclick="closePopovers();toggleUserStatus(${{u.id}},'${{nextStatus}}')">${{u.status==='active'?'停用账号':'启用账号'}}</button>
    <div class="popover-divider"></div>
    <button class="popover-item danger" ${{isSelf?'disabled':''}} onclick="closePopovers();removeUser(${{u.id}})">删除用户</button>`;
  togglePopover(trigger, 'row-popover');
}}
async function updateUser(id, patch) {{
  try {{ await api('PATCH', `/api/admin/users/${{id}}`, patch); showToast('账号已更新', {{type:'success'}}); loadUsers(); }}
  catch (e) {{ showToast(e.message, {{type:'danger'}}); }}
}}
async function toggleUserStatus(id, status) {{
  if (status === 'disabled') {{
    const ok = await auiConfirm('停用后该账号的全部设备会话会立即强制下线。', {{title:'停用账号', confirmText:'确认停用', danger:true}});
    if (!ok) return;
  }}
  await updateUser(id, {{status}});
}}
async function issueUserRecover(id) {{
  const u = usersCache.find(x => x.id === id);
  const uname = u ? u.username : String(id);
  try {{
    const res = await api('POST', `/api/admin/users/${{id}}/recover`, {{ttl_seconds: 600}});
    $('user-recover-banner').innerHTML = `<div class="callout accent code-callout"><span>@${{escapeHtml(uname)}} 恢复码（10 分钟）</span><div class="code-callout-right"><span class="copy-chip mono" data-aui-copy="${{escapeHtml(res.code)}}">${{escapeHtml(res.code)}}</span><button class="icon-btn" onclick="$('user-recover-banner').innerHTML=''" aria-label="关闭">✕</button></div></div>`;
    showToast('恢复码已生成', {{type:'success'}});
  }} catch (e) {{ showToast(e.message, {{type:'danger'}}); }}
}}
async function removeUser(id) {{
  const u = usersCache.find(x => x.id === id);
  const uname = u ? u.username : String(id);
  const ok = await auiConfirm(`将永久删除 @${{uname}} 及其通行密钥与会话记录。`, {{title:'删除用户', confirmText:'删除', danger:true}});
  if (!ok) return;
  try {{ await api('DELETE', `/api/admin/users/${{id}}`); showToast('用户已删除', {{type:'success'}}); loadUsers(); }}
  catch (e) {{ showToast(e.message, {{type:'danger'}}); }}
}}

// --- Devices ---
async function loadDevices() {{
  const data = await api('GET', '/api/admin/devices');
  devicesCache = data.items || [];
  renderDevicesTable();
}}
function setDevFilter(f, btn) {{
  devFilter = f;
  switchSubView('.noop', 'none', btn);
  renderDevicesTable();
}}
function renderDevicesTable() {{
  const q = ($('dev-search')?.value || '').trim().toLowerCase();
  const list = devicesCache.filter(d => {{
    const isAppOnly = d.channel_type === 'app_session';
    const isEffectivelyOnline = isAppOnly ? !!d.online : (!!d.active && !d.muted);
    if (devFilter === 'active' && !isEffectivelyOnline) return false;
    if (devFilter === 'muted' && !d.muted) return false;
    if (q && !(`${{d.name}} ${{d.platform}} ${{d.app_version}}`.toLowerCase().includes(q))) return false;
    return true;
  }});
  $('devices-table-wrap').style.display = list.length ? '' : 'none';
  $('devices-empty').style.display = list.length ? 'none' : 'flex';
  $('devices-tbody').innerHTML = list.map(d => {{
    const isAppOnly = d.channel_type === 'app_session';
    const devLabel = String(d.name || '未命名设备');
    const platLabel = String(d.platform || d.channel_type || '');
    const isIPad = /ipad/i.test(devLabel) || /ipados/i.test(platLabel);
    const isIPhone = !isIPad && (/iphone/i.test(devLabel) || /\bios\b/i.test(platLabel));
    const kindIcon = isIPad ? '📱' : (isIPhone ? '📱' : (d.channel_type === 'webpush' ? '🌐' : '💻'));
    const chanTag = d.channel_type === 'apns'
      ? ('<span class="tag accent">APNs</span>' + (d.e2e_enabled ? '<span class="tag success" title="已上报 RFC 9180 HPKE 公钥">E2E</span>' : '<span class="tag neutral" title="未上报 HPKE 公钥，auto 模式下走明文兼容">明文</span>'))
      : (isAppOnly ? '<span class="tag neutral">应用会话</span>' : '<span class="tag neutral">WebPush</span>');
    let tag;
    if (isAppOnly) {{
      tag = d.online ? '<span class="tag success">● 在线</span>' : '<span class="tag neutral">离线</span>';
    }} else if (!d.active) {{
      tag = '<span class="tag danger">已失效</span>';
    }} else if (d.muted) {{
      tag = '<span class="tag warning">已静音</span>';
    }} else if (d.online) {{
      tag = '<span class="tag success">● 在线</span>';
    }} else {{
      tag = '<span class="tag accent">● 推送就绪</span>';
    }}
    const encId = encodeJsAttr(d.id);
    let errText = '<span class="val-sub">—</span>';
    if (d.last_error) {{
      const stPrefix = d.last_push_status === 'retrying'
        ? '<span class="tag warning" style="margin-right:4px;">重试中</span>'
        : (d.last_push_status === 'e2e_key_missing' ? '<span class="tag warning" style="margin-right:4px;">缺公钥</span>' : '');
      errText = `<div style="display:flex;align-items:center;gap:4px;">${{stPrefix}}<span class="cell-truncate" style="color:var(--danger);" title="${{escapeHtml(d.last_error)}}">${{escapeHtml(d.last_error)}}</span></div>`;
    }} else if (d.last_push_ok_at > 0) {{
      const pushTs = formatLocalDateTime(d.last_push_ok_at);
      errText = `<span style="color:var(--success);font-size:12px;">✓ 已提交</span> <span class="val-sub mono tabular">${{escapeHtml(pushTs || '—')}}</span>`;
    }}
    const sentCnt = Number(d.push_sent_count || 0);
    const failCnt = Number(d.push_failed_count || 0);
    let fwdCell = '<span class="val-sub">—</span>';
    if (!isAppOnly) {{
      const failSub = failCnt > 0 ? `<div class="val-sub mono tabular" style="color:var(--danger);font-size:11px;">失败 ${{failCnt.toLocaleString()}}</div>` : '';
      fwdCell = `<div class="mono tabular" style="font-weight:600;">${{sentCnt.toLocaleString()}}</div>${{failSub}}`;
    }}
    const testBtn = isAppOnly ? '' : `<button class="action-btn" onclick="sendDevTest('${{encId}}')">测试</button>`;
    return `<tr>
      <td><div style="font-weight:600;display:flex;align-items:center;gap:6px;"><span>${{kindIcon}}</span><span>${{escapeHtml(devLabel)}}</span>${{chanTag}}</div><div class="geo-subline">${{escapeHtml(platLabel)}}</div></td>
      <td>${{tag}}</td>
      <td class="mono tabular">${{escapeHtml(d.app_version || '—')}}</td>
      <td>${{fwdCell}}</td>
      <td>${{timeCell(d.last_seen_at)}}</td>
      <td>${{errText}}</td>
      <td class="col-right">
        <div class="cell-actions" style="justify-content:flex-end;">
          ${{testBtn}}
          <button class="icon-btn" onclick="openDevMenu(event,this,'${{encId}}',${{!!d.muted}})" aria-label="更多操作">⋯</button>
        </div>
      </td>
    </tr>`;
  }}).join('');
}}
function openDevMenu(ev, trigger, encId, isMuted) {{
  if (ev) ev.stopPropagation();
  const menu = $('row-popover');
  menu.innerHTML = `
    <button class="popover-item" onclick="closePopovers();setDevMute('${{encId}}',${{!isMuted}})">${{isMuted ? '取消静音' : '静音设备'}}</button>
    <div class="popover-divider"></div>
    <button class="popover-item danger" onclick="closePopovers();removeDev('${{encId}}')">移除设备</button>`;
  togglePopover(trigger, 'row-popover');
}}
async function sendDevTest(encId) {{
  try {{ await api('POST', `/api/admin/devices/${{encId}}/test`, {{}}); showToast('测试推送已发送', {{type:'success'}}); loadDevices(); }}
  catch (e) {{ showToast(e.message, {{type:'danger'}}); }}
}}
async function setDevMute(encId, muted) {{
  try {{ await api('PATCH', `/api/admin/devices/${{encId}}`, {{muted}}); showToast(muted?'已静音':'已恢复通知', {{type:'success'}}); loadDevices(); }}
  catch (e) {{ showToast(e.message, {{type:'danger'}}); }}
}}
async function removeDev(encId) {{
  const ok = await auiConfirm('移除后该设备将不再收到推送。', {{title:'移除设备', confirmText:'移除', danger:true}});
  if (!ok) return;
  try {{ await api('DELETE', `/api/admin/devices/${{encId}}`); showToast('设备已移除', {{type:'success'}}); loadDevices(); }}
  catch (e) {{ showToast(e.message, {{type:'danger'}}); }}
}}
async function pruneOfflineDevices() {{
  const ok = await auiConfirm('将清理所有已失效及超过 24 小时未活跃的离线旧版本设备记录，当前在线及 APNs 推送设备不受影响。', {{title:'清理离线设备', confirmText:'清理', danger:true}});
  if (!ok) return;
  try {{
    const res = await api('POST', '/api/admin/devices/prune', {{}});
    showToast(`已清理 ${{res.removed || 0}} 台离线旧设备`, {{type:'success'}});
    loadDevices();
  }} catch (e) {{ showToast(e.message, {{type:'danger'}}); }}
}}

// --- Sessions ---
let sessionsCache = [];
let sessFilter = 'all';
function setSessFilter(f, btn) {{
  sessFilter = f;
  switchSubView('.noop', 'none', btn);
  renderSessionsTable();
}}
async function loadSessions() {{
  const data = await api('GET', '/api/admin/sessions');
  sessionsCache = data.items || [];
  renderSessionsTable();
}}
function renderSessionsTable() {{
  const mineCount = currentUser ? sessionsCache.filter(s => s.user_id === currentUser.id).length : sessionsCache.length;
  const sumEl = $('sessions-summary');
  if (sumEl) sumEl.textContent = `全站活跃会话 ${{sessionsCache.length}} 条 · 当前账号 ${{mineCount}} 条（App 仅显示当前账号）`;
  const items = sessionsCache.filter(s => {{
    if (sessFilter === 'mine' && currentUser && s.user_id !== currentUser.id) return false;
    return true;
  }});
  $('sessions-table-wrap').style.display = items.length ? '' : 'none';
  $('sessions-empty').style.display = items.length ? 'none' : 'flex';
  $('sessions-tbody').innerHTML = items.map(s => {{
    const isCur = currentSessionId && s.id === currentSessionId;
    return `<tr>
      <td><div style="font-weight:600;display:flex;align-items:center;gap:6px;">${{escapeHtml(s.display_name)}}${{isCur ? '<span class="tag accent">当前</span>' : ''}}</div><div class="geo-subline mono">@${{escapeHtml(s.username)}}</div></td>
      <td>${{escapeHtml(s.device_name || '—')}}</td>
      <td class="mono">${{escapeHtml(s.ip || '—')}}</td>
      <td>${{timeCell(s.last_seen_at)}}</td>
      <td>${{timeCell(s.expires_at)}}</td>
      <td class="col-right"><button class="action-btn danger" onclick="revokeSess('${{encodeJsAttr(s.id)}}')">强制下线</button></td>
    </tr>`;
  }}).join('');
}}
async function cleanupDupSessions() {{
  const ok = await auiConfirm('将合并同一设备的历史重复会话，仅保留最新一条及当前会话。', {{title:'清理重复会话', confirmText:'清理', danger:true}});
  if (!ok) return;
  try {{
    const res = await api('POST', '/api/admin/sessions/cleanup', {{}});
    showToast(`已清理 ${{res.revoked || 0}} 条重复会话`, {{type:'success'}});
    loadSessions();
  }} catch (e) {{ showToast(e.message, {{type:'danger'}}); }}
}}
async function revokeSess(encSid) {{
  const ok = await auiConfirm('该设备将立即失去访问权限并退出登录。', {{title:'强制下线', confirmText:'下线', danger:true}});
  if (!ok) return;
  try {{ await api('DELETE', `/api/admin/sessions/${{encSid}}`); showToast('会话已吊销', {{type:'success'}}); loadSessions(); }}
  catch (e) {{ showToast(e.message, {{type:'danger'}}); }}
}}

// --- Invites ---
async function loadInvites() {{
  const data = await api('GET', '/api/admin/invites');
  const items = data.items || [];
  $('invites-summary').textContent = `${{items.length}} 条有效邀请码`;
  $('invites-table-wrap').style.display = items.length ? '' : 'none';
  $('invites-empty').style.display = items.length ? 'none' : 'flex';
  $('invites-tbody').innerHTML = items.map(i => `<tr>
    <td><span class="tag ${{i.role==='admin'?'accent':'neutral'}}">${{i.role==='admin'?'管理员':'成员'}}</span></td>
    <td>${{escapeHtml(INVITE_PURPOSE_LABEL[i.purpose] || i.purpose)}}</td>
    <td>${{escapeHtml(i.note || '—')}}</td>
    <td>${{timeCell(i.expires_at)}}</td>
    <td class="col-right"><button class="action-btn danger" onclick="revokeInv('${{encodeJsAttr(i.id)}}')">作废</button></td>
  </tr>`).join('');
}}
function openInviteModal() {{
  $('m-inv-note').value = '';
  openModal('modal-invite');
  setTimeout(() => AUI.refreshSegmentedControls(), 30);
}}
function setNewInviteRole(role, btn) {{
  newInviteRole = role;
  switchSubView('.noop', 'none', btn);
}}
async function submitCreateInvite() {{
  try {{
    const res = await api('POST', '/api/admin/invites', {{
      role: newInviteRole,
      ttl_seconds: parseInt($('m-inv-ttl').value, 10) || 900,
      note: $('m-inv-note').value.trim(),
    }});
    closeModal('modal-invite');
    navTo('p-invites', '邀请码');
    $('invite-code-banner').innerHTML = `<div class="callout accent code-callout"><span>新邀请码</span><div class="code-callout-right"><span class="copy-chip mono" data-aui-copy="${{escapeHtml(res.code)}}">${{escapeHtml(res.code)}}</span><button class="icon-btn" onclick="$('invite-code-banner').innerHTML=''" aria-label="关闭">✕</button></div></div>`;
    showToast('邀请码已生成', {{type:'success'}});
  }} catch (e) {{ showToast(e.message, {{type:'danger'}}); }}
}}
async function revokeInv(encId) {{
  try {{ await api('DELETE', `/api/admin/invites/${{encId}}`); showToast('已作废', {{type:'success'}}); loadInvites(); }}
  catch (e) {{ showToast(e.message, {{type:'danger'}}); }}
}}

// --- Push Keys ---
async function loadKeys() {{
  const kData = await api('GET', '/api/admin/keys');
  const items = kData.items || [];
  $('keys-summary').textContent = `我的推送密钥 · ${{items.length}} 把`;
  $('keys-table-wrap').style.display = items.length ? '' : 'none';
  $('keys-empty').style.display = items.length ? 'none' : 'flex';
  $('keys-tbody').innerHTML = items.map(k => {{
    const tok = String(k.token || '');
    const mask = tok.length > 14 ? (tok.slice(0, 10) + '…' + tok.slice(-4)) : tok;
    return `<tr>
      <td style="font-weight:600;">${{escapeHtml(k.name)}}</td>
      <td><span class="copy-chip mono" data-aui-copy="${{escapeHtml(tok)}}">${{escapeHtml(mask)}}</span></td>
      <td class="mono">${{escapeHtml(k.channel_scope || '全部频道')}}</td>
      <td>${{timeCell(k.last_used_at)}}</td>
      <td class="col-right"><button class="action-btn danger" onclick="removeKey(${{k.id}})">删除</button></td>
    </tr>`;
  }}).join('');
}}
async function openKeyModal() {{
  $('m-key-name').value = '';
  $('m-key-scope').value = '';
  openModal('modal-key');
}}
async function submitCreateKey() {{
  try {{
    const res = await api('POST', '/api/admin/keys', {{
      name: $('m-key-name').value.trim() || '新密钥',
      channel_scope: $('m-key-scope').value.trim(),
    }});
    closeModal('modal-key');
    await loadKeys();
    if (res.token) {{
      $('key-new-banner').innerHTML = `<div class="callout success code-callout"><span>新推送密钥</span><div class="code-callout-right"><span class="copy-chip mono" data-aui-copy="${{escapeHtml(res.token)}}">${{escapeHtml(res.token)}}</span><button class="icon-btn" onclick="$('key-new-banner').innerHTML=''" aria-label="关闭">✕</button></div></div>`;
    }}
    showToast('推送密钥已创建', {{type:'success'}});
  }} catch (e) {{ showToast(e.message, {{type:'danger'}}); }}
}}
async function removeKey(id) {{
  const ok = await auiConfirm('删除后使用该密钥的推送将返回 401。', {{title:'删除推送密钥', confirmText:'删除', danger:true}});
  if (!ok) return;
  try {{ await api('DELETE', `/api/admin/keys/${{id}}`); showToast('密钥已删除', {{type:'success'}}); loadKeys(); }}
  catch (e) {{ showToast(e.message, {{type:'danger'}}); }}
}}

['adm-pwd-user', 'adm-pwd-pass'].forEach(id => {{
  const el = $(id);
  if (el) el.addEventListener('keydown', e => {{ if (e.key === 'Enter') $('btn-pwd-login').click(); }});
}});
['reg-invite', 'reg-user', 'reg-name'].forEach(id => {{
  const el = $(id);
  if (el) el.addEventListener('keydown', e => {{ if (e.key === 'Enter') $('btn-pk-reg').click(); }});
}});
if ($('m-inv-note')) $('m-inv-note').addEventListener('keydown', e => {{ if (e.key === 'Enter') submitCreateInvite(); }});
['m-key-name', 'm-key-scope'].forEach(id => {{
  const el = $(id);
  if (el) el.addEventListener('keydown', e => {{ if (e.key === 'Enter') submitCreateKey(); }});
}});

AUI.registerCommands([
  {{ group: '权限与注册', title: '切换开放自主注册', subtitle: '允许或禁止免邀请码注册新账号', action: () => togglePublicRegistration(!openRegistration) }},
  {{ group: '权限与注册', title: '切换用户名密码登录', subtitle: '允许或禁止已设密码的用户使用用户名密码登录', action: () => togglePasswordLogin(!allowPasswordLogin) }},
  {{ group: '快捷操作', title: '生成邀请码', subtitle: '创建一次性成员或管理员邀请码', action: () => openInviteModal() }},
  {{ group: '快捷操作', title: '新建推送密钥', subtitle: '签发新的发件 Push Key', action: () => openKeyModal() }},
  {{ group: '视图', title: '刷新当前页面', subtitle: '重新拉取服务端最新数据', action: () => refreshActivePage() }},
  {{ group: '账号', title: '退出管理后台', subtitle: '吊销当前浏览器会话', action: () => handleLogout() }},
]);

(async function boot() {{
  const hashId = window.location.hash ? window.location.hash.slice(1) : '';
  if (hashId && document.getElementById(hashId) && document.getElementById(hashId).classList.contains('page')) {{
    activePage = hashId;
  }}
  try {{
    const st = await api('GET', '/api/app/auth/status');
    if (typeof st.has_users === 'boolean') CFG.hasUsers = st.has_users;
    if (typeof st.allow_public_registration === 'boolean') {{
      CFG.allowPublicRegistration = st.allow_public_registration;
      openRegistration = st.allow_public_registration;
    }}
    if (typeof st.allow_password_login === 'boolean') {{
      CFG.allowPasswordLogin = st.allow_password_login;
      allowPasswordLogin = st.allow_password_login;
    }}
    if (st.authenticated && st.user && st.user.role === 'admin') {{
      currentUser = st.user;
      currentSessionId = st.user.session_id || '';
      enterConsole();
      return;
    }}
    if (st.authenticated && !st.user) {{
      try {{
        await api('GET', '/api/admin/overview');
        currentUser = null;
        currentSessionId = '';
        enterConsole();
        return;
      }} catch (_) {{}}
    }}
  }} catch (_) {{}}
  showLoginGate(CFG.hasUsers ? 'login' : 'reg', true);
}})();
</script>
</body>
</html>"""
