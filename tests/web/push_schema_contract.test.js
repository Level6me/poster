/* poster.push.v1 跨端同步守卫
 *
 * 单一事实来源：poster/schema.py 的契约常量 -> docs/push-schema-v1.json。
 * 本文件静态解析 8 处「块类型清单」并断言完全一致，防止新增/删除块时
 * 只改了后端或只改了某一端而留下隐性漂移（未知块会被三层静默丢弃，最难排查）。
 *
 * 覆盖位置（对应 docs/CONTENT_BLOCKS_GUIDE.md §9 的 SOP）：
 *  1. poster/schema.py            VALID_BLOCK_TYPES / PUSH_SCHEMA_V1.blocks_spec
 *  2. poster/service.py           _slim_blocks_for_list + patch_card 简写覆盖层
 *  3. poster/web/assets/poster.js buildBlockNode 分派
 *  4. poster/web/assets/poster.css 每块的根类名
 *  5. PosterModels.swift           PosterBlock 枚举 / init(from:) / encode(to:)
 *  6. BlockRendererView.swift      switch block + 对应原生 View
 *  7. README.md + 开发指南 + 落盘契约 JSON
 *  8. 本守卫 + tests/test_push_schema_contract.py + Swift 解码测试
 */
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '../..');
const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts), 'utf8');

const SCHEMA_PY = read('poster', 'schema.py');
const SERVICE_PY = read('poster', 'service.py');
const POSTER_JS = read('poster', 'web', 'assets', 'poster.js');
const POSTER_CSS = read('poster', 'web', 'assets', 'poster.css');
const MODELS_SWIFT = read('ios', 'Packages', 'PosterSharedKit', 'Sources', 'PosterSharedKit', 'Models', 'PosterModels.swift');
const RENDERER_SWIFT = read('ios', 'PosterApp', 'Features', 'Blocks', 'BlockRendererView.swift');
const BLOCKS_DIR = path.join(ROOT, 'ios', 'PosterApp', 'Features', 'Blocks');
// 部分块视图（如 SafeHTMLBlockView）定义在独立文件，而非 BlockRendererView.swift。
const ALL_BLOCK_SWIFT = fs.readdirSync(BLOCKS_DIR)
  .filter((f) => f.endsWith('.swift'))
  .map((f) => fs.readFileSync(path.join(BLOCKS_DIR, f), 'utf8'))
  .join('\n');
const README = read('README.md');
const GUIDE = read('docs', 'CONTENT_BLOCKS_GUIDE.md');
const CONTRACT = JSON.parse(read('docs', 'push-schema-v1.json'));

const BLOCKS = CONTRACT.block_types;
const sorted = (values) => [...new Set(values)].sort();

function slice(text, startMarker, endMarker) {
  const start = text.indexOf(startMarker);
  assert.notEqual(start, -1, `找不到起始标记：${startMarker}`);
  const end = endMarker ? text.indexOf(endMarker, start + startMarker.length) : text.length;
  assert.ok(end > start, `找不到结束标记：${endMarker}`);
  return text.slice(start, end);
}

/** 读 poster/schema.py 里形如 `NAME: tuple[str, ...] = ("a", "b")` 的有序常量。 */
function pyTuple(name) {
  return [...slice(SCHEMA_PY, `${name}:`, ')').matchAll(/"([^"]+)"/g)].map((m) => m[1]);
}

// ---------- 各端类型清单（静态解析真实实现，而不是复制一份期望值） ----------

const backendTypes = pyTuple('VALID_BLOCK_TYPES');

const buildBlockNode = slice(POSTER_JS, 'function buildBlockNode(', '\n    return null;\n  }');
const jsTypes = [...buildBlockNode.matchAll(/blk\.type === '([a-z_]+)'/g)].map((m) => m[1]);

const modelsFromEnum = MODELS_SWIFT.slice(MODELS_SWIFT.indexOf('public enum PosterBlock'));
const enumBody = slice(modelsFromEnum, 'public enum PosterBlock', 'enum CodingKeys');
const swiftEnumTypes = [...enumBody.matchAll(/^\s*case ([a-z]+)\(/gm)]
  .map((m) => m[1]).filter((t) => t !== 'unknown');
const initBody = slice(modelsFromEnum, 'public init(from decoder: Decoder) throws {', 'public func encode');
const swiftDecodeTypes = [...initBody.matchAll(/case "([a-z_]+)":/g)].map((m) => m[1]);
const encodeBody = slice(modelsFromEnum, 'public func encode(to encoder: Encoder) throws {', '// MARK: - Actions');
const swiftEncodeTypes = [...encodeBody.matchAll(/case \.([a-z]+)\(/g)]
  .map((m) => m[1]).filter((t) => t !== 'unknown');
const rendererSwitch = slice(RENDERER_SWIFT, 'switch block {', 'case .unknown:');
const swiftRenderTypes = [...rendererSwitch.matchAll(/case \.([a-z]+)\(/g)].map((m) => m[1]);

const readmeTable = slice(README, '#### 2.1 逐块字段速查', '#### 2.2');
const readmeTypes = [...readmeTable.matchAll(/^\| `([a-z]+)` \|/gm)]
  .map((m) => m[1]).filter((t) => t !== 'type');
const guideTypes = [...GUIDE.matchAll(/^### 3\.\d+ `([a-z]+)`/gm)].map((m) => m[1]);

const patchBody = slice(SERVICE_PY, 'def patch_card(', '\n    def ');
const patchBlockKeys = [...patchBody.matchAll(/if "([a-z_]+)" in raw_patch/g)]
  .map((m) => m[1]).filter((k) => BLOCKS.includes(k));
const liteBody = slice(SERVICE_PY, 'def _slim_blocks_for_list(', '\ndef ');
const liteTypes = [...liteBody.matchAll(/btype == "([a-z]+)"/g)].map((m) => m[1]);

// ---------- 契约自身的完整性 ----------

test('契约：v1 元数据与版本演进策略完整', () => {
  assert.equal(CONTRACT.schema_version, 1);
  assert.equal(CONTRACT.spec, 'poster.push.v1');
  assert.equal(CONTRACT.versioning.artifact, 'docs/push-schema-v1.json');
  assert.match(CONTRACT.versioning.regenerate, /tools\/export_push_schema\.py/);
  assert.match(CONTRACT.versioning.policy, /向后兼容/);
  assert.ok(fs.existsSync(path.join(ROOT, 'tools', 'export_push_schema.py')));
  // 运行时端点必须直接返回同一对象，不能是另一份手写副本。
  assert.match(read('poster', 'server.py'), /_respond_json\(200, PUSH_SCHEMA_V1\)/);
});

test('契约：块/动作/枚举/上限/白名单/端点能力全部落盘', () => {
  assert.deepEqual(sorted(Object.keys(CONTRACT.blocks_spec)), sorted(BLOCKS));
  assert.equal(BLOCKS.length, 7);
  assert.deepEqual(sorted(Object.keys(CONTRACT.actions_spec)), ['copy', 'open_url', 'webhook']);
  assert.deepEqual(CONTRACT.action_types, ['open_url', 'copy', 'webhook']);
  assert.deepEqual(CONTRACT.block_type_aliases, { kv: 'metrics' });
  assert.deepEqual(CONTRACT.action_type_aliases, { url: 'open_url' });
  assert.deepEqual(sorted(Object.keys(CONTRACT.block_limits)), sorted(BLOCKS));
  assert.deepEqual(sorted(Object.keys(CONTRACT.block_field_aliases)), sorted(BLOCKS));
  assert.equal(CONTRACT.top_level_shorthands.length, 5);
  assert.deepEqual(sorted(CONTRACT.top_level_shorthands), ['bilingual', 'html', 'metrics', 'progress', 'timeline']);

  const whitelist = CONTRACT.html_whitelist;
  for (const key of [
    'inline_allowed_tags', 'drop_content_tags', 'sandbox_forbidden_tags',
    'safe_css_properties', 'safe_display_values', 'dangerous_css_patterns',
    'sandbox_banned_css_properties', 'link_policy', 'sandbox_iframe',
  ]) {
    assert.ok(whitelist[key], `html_whitelist 缺少 ${key}`);
    if (Array.isArray(whitelist[key])) assert.ok(whitelist[key].length, `html_whitelist.${key} 不应为空`);
  }
  assert.deepEqual(sorted(CONTRACT.html_modes), ['inline', 'sandbox']);
  assert.deepEqual(sorted(CONTRACT.gallery_layouts), ['grid', 'hero', 'stack']);

  assert.deepEqual(sorted(CONTRACT.clients.web_pwa_detail.blocks), sorted(BLOCKS));
  assert.deepEqual(sorted(CONTRACT.clients.ios_app_detail.blocks), sorted(BLOCKS));
  assert.deepEqual(CONTRACT.clients.widget_live_activity.blocks, ['progress']);
  assert.deepEqual(CONTRACT.clients.web_push.blocks, []);
  assert.equal(Object.keys(CONTRACT.endpoint_capabilities).length, 4);
});

test('契约：后端枚举常量与落盘 JSON 同源', () => {
  assert.deepEqual(pyTuple('VALID_BLOCK_TYPES'), BLOCKS);
  assert.deepEqual(pyTuple('VALID_ACTION_TYPES'), CONTRACT.action_types);
  assert.deepEqual(pyTuple('TONE_ORDER'), CONTRACT.tones);
  assert.deepEqual(pyTuple('LEVEL_ORDER'), CONTRACT.levels);
  assert.deepEqual(pyTuple('MODE_ORDER'), CONTRACT.modes);
  assert.deepEqual(pyTuple('KIND_ORDER'), CONTRACT.kinds);
  assert.deepEqual(pyTuple('HTML_MODE_ORDER'), CONTRACT.html_modes);
  assert.deepEqual(pyTuple('GALLERY_LAYOUT_ORDER'), CONTRACT.gallery_layouts);
  const aliasBody = slice(SCHEMA_PY, '_LEVEL_ALIASES:', '}');
  const aliasKeys = [...aliasBody.matchAll(/^\s*"([^"]+)":/gm)].map((m) => m[1]);
  assert.deepEqual(sorted(aliasKeys), sorted(Object.keys(CONTRACT.level_aliases)));
});

// ---------- 核心：8 处类型清单必须完全一致 ----------

test('同步守卫：后端 / Web / iOS / 文档 / 契约的 7 种块清单完全一致', () => {
  const expected = sorted(BLOCKS);
  const inventories = {
    'schema.py VALID_BLOCK_TYPES': backendTypes,
    'blocks_spec 键': Object.keys(CONTRACT.blocks_spec),
    'poster.js buildBlockNode': jsTypes,
    'PosterModels.swift enum': swiftEnumTypes,
    'PosterModels.swift init(from:)': swiftDecodeTypes,
    'PosterModels.swift encode(to:)': swiftEncodeTypes,
    'BlockRendererView.swift switch': swiftRenderTypes,
    'README.md §2.1 速查表': readmeTypes,
    'CONTENT_BLOCKS_GUIDE.md §3': guideTypes,
    'block_limits': Object.keys(CONTRACT.block_limits),
    'block_field_aliases': Object.keys(CONTRACT.block_field_aliases),
    'renderers': Object.keys(CONTRACT.blocks_spec).filter((t) => CONTRACT.blocks_spec[t].renderers),
  };
  for (const [name, values] of Object.entries(inventories)) {
    assert.deepEqual(sorted(values), expected, `${name} 与契约 block_types 不一致`);
  }
});

test('同步守卫：actions 3 种在契约 / 后端 / Web / iOS 一致', () => {
  assert.deepEqual(sorted(CONTRACT.action_types), ['copy', 'open_url', 'webhook']);
  const actionBar = read('ios', 'PosterApp', 'Features', 'Blocks', 'ActionBarView.swift');
  for (const t of CONTRACT.action_types) {
    assert.ok(SCHEMA_PY.includes(`"${t}"`), `schema.py 缺少动作 ${t}`);
    assert.ok(actionBar.includes(t), `ActionBarView.swift 缺少动作 ${t}`);
  }
  assert.match(POSTER_JS, /open_url/);
  assert.match(POSTER_JS, /webhook/);
  assert.match(POSTER_JS, /copy/);
});

test('同步守卫：PATCH 简写覆盖层与 lite 裁剪与契约声明一致', () => {
  const patchSpec = CONTRACT.endpoint_capabilities['PATCH /api/v1/cards/<key>'];
  assert.deepEqual(sorted(patchBlockKeys), sorted(patchSpec.shorthand_overlays));
  assert.ok(!patchBlockKeys.includes('gallery'), '当前实现中 gallery 没有 PATCH 简写；若已补齐请同步更新契约');
  assert.ok(!patchBlockKeys.includes('markdown'), '当前实现中 markdown 没有 PATCH 简写；若已补齐请同步更新契约');

  const liteSpec = CONTRACT.endpoint_capabilities['GET /api/app/messages?lite=1'];
  assert.deepEqual(sorted(liteTypes), sorted(liteSpec.kept_blocks));
  assert.equal(liteSpec.truncated_flag, true);

  // POST/PUT 顶层简写 = PATCH 简写覆盖层（若将来补齐 2 种，三处一起改）。
  assert.deepEqual(
    sorted(CONTRACT.endpoint_capabilities['POST /api/v1/push'].top_level_shorthands),
    sorted(CONTRACT.endpoint_capabilities['PUT /api/v1/cards/<key>'].top_level_shorthands),
  );
  assert.deepEqual(sorted(CONTRACT.top_level_shorthands), sorted(patchSpec.shorthand_overlays));
});

test('同步守卫：SOP 的 8 处文件都存在且被本守卫解析', () => {
  for (const rel of [
    'poster/schema.py',
    'poster/service.py',
    'poster/web/assets/poster.js',
    'poster/web/assets/poster.css',
    'ios/Packages/PosterSharedKit/Sources/PosterSharedKit/Models/PosterModels.swift',
    'ios/PosterApp/Features/Blocks/BlockRendererView.swift',
    'README.md',
    'docs/CONTENT_BLOCKS_GUIDE.md',
    'docs/push-schema-v1.json',
    'tests/test_push_schema_contract.py',
  ]) {
    assert.ok(fs.existsSync(path.join(ROOT, rel)), `SOP 引用的文件缺失：${rel}`);
  }
  assert.match(GUIDE, /必须同步的 8 处/);
  assert.match(GUIDE, /tests\/web\/push_schema_contract\.test\.js/);
  assert.match(GUIDE, /PosterSharedKitTests\.swift/);
});

// ---------- 七块参数化：每一块都必须有真实落地的渲染实现 ----------

for (const [index, type] of BLOCKS.entries()) {
  test(`七块参数化 ${index + 1}/7：${type} 在 8 处都有实现`, () => {
    const spec = CONTRACT.blocks_spec[type];
    assert.ok(spec, `契约缺少 ${type} 的 blocks_spec`);
    assert.ok(spec.renderers, `${type} 缺少 renderers 映射`);
    assert.ok(spec.limits && Object.keys(spec.limits).length, `${type} 缺少绑定上限`);
    assert.ok(spec.field_aliases, `${type} 缺少字段别名声明`);

    assert.ok(jsTypes.includes(type), `poster.js buildBlockNode 缺少 ${type} 分支`);
    assert.ok(swiftEnumTypes.includes(type), `PosterBlock 枚举缺少 ${type}`);
    assert.ok(swiftDecodeTypes.includes(type), `init(from:) 缺少 ${type}`);
    assert.ok(swiftEncodeTypes.includes(type), `encode(to:) 缺少 ${type}`);
    assert.ok(swiftRenderTypes.includes(type), `BlockRendererView 缺少 ${type}`);
    assert.ok(readmeTypes.includes(type), `README 速查表缺少 ${type}`);
    assert.ok(guideTypes.includes(type), `开发指南 §3 缺少 ${type}`);

    const cssClass = spec.renderers.web_css_class;
    assert.match(POSTER_CSS, new RegExp(`\\.${cssClass}\\s*\\{`), `poster.css 缺少 .${cssClass}`);
    const iosView = spec.renderers.ios_view;
    assert.ok(RENDERER_SWIFT.includes(`${iosView}(`), `BlockRendererView 未调用 ${iosView}`);
    assert.ok(ALL_BLOCK_SWIFT.includes(`struct ${iosView}`), `Features/Blocks 下未定义 ${iosView}`);
  });
}
