/* Poster 前端纯逻辑测试脚手架
 *
 * 使用 Node 内置 node:test / node:assert，零外部依赖、零第三方 CDN。
 * 被测函数由 poster/web/assets/poster.js 以 CommonJS 导出（浏览器中无 module，
 * 不受影响），保证测试的就是线上实际使用的实现。
 *
 * 覆盖：generation/快照命名空间 key、keyed diff key 编码、URL 白名单、
 * Idempotency-Key 生成。
 */
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const pure = require('../../poster/web/assets/poster.js');

const SNAPSHOT_PREFIX = 'poster_boot_snapshot_v1';

// ---------- generation / 快照 key ----------
test('nsFromMailbox 按信箱划分命名空间', () => {
  assert.equal(pure.nsFromMailbox(null), 'public');
  assert.equal(pure.nsFromMailbox(undefined), 'public');
  assert.equal(pure.nsFromMailbox({ is_admin: true }), 'admin');
  assert.equal(pure.nsFromMailbox({ owner_key_id: 7 }), 'k7');
  assert.equal(pure.nsFromMailbox({ owner_key_id: 0 }), 'k0');
  assert.equal(pure.nsFromMailbox({ owner_key_id: null }), 'public');
});

test('buildSnapshotKey 不同信箱键互不碰撞（避免跨信箱残留）', () => {
  const a = pure.buildSnapshotKey(SNAPSHOT_PREFIX, pure.nsFromMailbox({ owner_key_id: 1 }));
  const b = pure.buildSnapshotKey(SNAPSHOT_PREFIX, pure.nsFromMailbox({ owner_key_id: 2 }));
  const adm = pure.buildSnapshotKey(SNAPSHOT_PREFIX, pure.nsFromMailbox({ is_admin: true }));
  assert.notEqual(a, b);
  assert.notEqual(a, adm);
  assert.ok(a.startsWith(`${SNAPSHOT_PREFIX}::`));
  assert.match(a, /::k1$/);
  assert.equal(pure.buildSnapshotKey(SNAPSHOT_PREFIX, ''), `${SNAPSHOT_PREFIX}::public`);
});

// ---------- keyed diff key 编码 ----------
test('inboxItemKey 使用 JSON.stringify 且以 "m" 开头', () => {
  const key = pure.inboxItemKey({ id: 1, title: 't', blocks: [], tags: [] }, false);
  assert.ok(key.startsWith('['), '应为 JSON 数组编码');
  const parsed = JSON.parse(key);
  assert.equal(parsed[0], 'm');
  assert.equal(parsed[1], 1);
});

test('inboxItemKey 不会出现 "|" 字段碰撞', () => {
  const a = pure.inboxItemKey({ id: 1, card_key: 'x|y', title: 'z' }, false);
  const b = pure.inboxItemKey({ id: 1, card_key: 'x', title: 'y|z' }, false);
  assert.notEqual(a, b);
});

test('inboxItemKey 纳入所有渲染字段（任一带 | 字段变化都改变 key）', () => {
  const base = {
    id: 1, card_key: 'k', is_read: false, kind: 'message', starred: false,
    pinned: false, revision: 1, title: 't', subtitle: '', summary: '', body: '',
    updated_at: 100, created_at: 100, level: 'active', channel: 'default',
    thread: '', copy: '', image: '', icon: '', auto_copy: false,
    blocks: [], tags: [], history: {},
  };
  const baseKey = pure.inboxItemKey(base, false);
  const changes = {
    subtitle: 's', summary: 'sm', body: 'b|d', blocks: [{ type: 'metrics', items: [] }],
    tags: ['a'], copy: 'c', thread: 'th', image: 'https://example.com/i.png',
    level: 'critical', channel: 'ops', icon: 'https://example.com/a.png',
    auto_copy: true, history: { cpu: [1, 2] }, revision: 2, is_read: true,
    starred: true, pinned: true, updated_at: 101, created_at: 99,
  };
  for (const [field, value] of Object.entries(changes)) {
    const changed = Object.assign({}, base, { [field]: value });
    assert.notEqual(
      pure.inboxItemKey(changed, false), baseKey,
      `字段 ${field} 变化必须改变 key（否则会复用陈旧节点/闭包）`
    );
  }
});

test('inboxItemKey 稳定且线程模式独立编码', () => {
  const m = { id: 2, title: 'a', blocks: [], tags: [] };
  assert.equal(pure.inboxItemKey(m, false), pure.inboxItemKey(m, false));
  const t = pure.inboxItemKey(
    { is_thread: true, channel: 'c', thread: 'th', count: 3, unread: 1, latest: m }, true
  );
  assert.ok(t.startsWith('['));
  assert.equal(JSON.parse(t)[0], 't');
  assert.notEqual(t, pure.inboxItemKey(m, false));
});

// ---------- URL 白名单 ----------
test('safeHttpUrl 仅放行 http/https', () => {
  assert.equal(pure.safeHttpUrl(''), '');
  assert.equal(pure.safeHttpUrl(null), '');
  assert.ok(pure.safeHttpUrl('https://example.com/a'));
  assert.ok(pure.safeHttpUrl('http://example.com/a'));
  assert.equal(pure.safeHttpUrl('javascript:alert(1)'), '');
  assert.equal(pure.safeHttpUrl('data:text/html,x'), '');
  assert.equal(pure.safeHttpUrl('vbscript:msgbox(1)'), '');
  assert.equal(pure.safeHttpUrl('ftp://example.com/x'), '');
  assert.equal(pure.safeHttpUrl('poster://open'), '');
  assert.equal(pure.safeHttpUrl('tel:10086'), '');
});

test('safeHttpUrl 默认拦截私网/本机/内网字面量', () => {
  const blocked = [
    'http://127.0.0.1/x', 'http://10.0.0.1/x', 'http://192.168.1.1/x',
    'http://169.254.169.254/latest/meta-data', 'http://172.16.0.1/x',
    'http://172.31.255.255/x', 'http://localhost/x', 'https://foo.local/x',
    'http://foo.internal/x', 'http://0.0.0.0/x',
  ];
  for (const u of blocked) {
    assert.equal(pure.safeHttpUrl(u), '', `应拦截 ${u}`);
  }
  // 公网地址与 172.32+ 段放行
  assert.ok(pure.safeHttpUrl('http://8.8.8.8/x'));
  assert.ok(pure.safeHttpUrl('https://example.com:8443/a'));
  assert.ok(pure.safeHttpUrl('http://172.32.0.1/x'));
});

test('safeHttpUrl 相对 URL 与 allowPrivate 选项', () => {
  const rel = pure.safeHttpUrl('/media/abcdef.png');
  assert.ok(rel.endsWith('/media/abcdef.png'));
  assert.ok(pure.safeHttpUrl('http://127.0.0.1/x', { allowPrivate: true }));
  assert.equal(pure.safeHttpUrl('http://127.0.0.1/x', { allowPrivate: false }), '');
});

// ---------- Idempotency-Key 生成 ----------
test('stableStringify 与键序无关', () => {
  assert.equal(
    pure.stableStringify({ b: 1, a: { d: 4, c: 3 } }),
    pure.stableStringify({ a: { c: 3, d: 4 }, b: 1 })
  );
  assert.equal(pure.stableStringify([1, { x: 2 }]), '[1,{"x":2}]');
});

test('fnvHashHex 输出确定性 32 位 hex', () => {
  const h = pure.fnvHashHex('abc');
  assert.match(h, /^[0-9a-f]{32}$/);
  assert.equal(h, pure.fnvHashHex('abc'));
  assert.notEqual(h, pure.fnvHashHex('abd'));
});

test('deriveIdempotencyCardKey 稳定、格式安全、不写入原始输入', () => {
  const p1 = { title: 'a', body: 'b', tags: ['x', 'y'] };
  const p2 = { tags: ['x', 'y'], body: 'b', title: 'a' };  // 键序不同
  const k1 = pure.deriveIdempotencyCardKey('source', p1);
  const k2 = pure.deriveIdempotencyCardKey('source', p2);
  assert.equal(k1, k2);
  assert.match(k1, /^idem-[0-9a-f]{32}$/);
  assert.equal(k1.length, 37);
  // 原始内容（含分隔符）绝不出现在结果里
  assert.ok(!k1.includes('|'));
  assert.ok(!k1.includes('ATTACKER'));
  assert.notEqual(k1, pure.deriveIdempotencyCardKey('source', Object.assign({}, p1, { title: 'c' })));
  assert.notEqual(k1, pure.deriveIdempotencyCardKey('other-source', p1));
  assert.equal(
    pure.deriveIdempotencyCardKey('s', 'ATTACKER|CONTROLLED'),
    pure.deriveIdempotencyCardKey('s', 'ATTACKER|CONTROLLED')
  );
});
