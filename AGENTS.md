# Poster Server 开发与发版规范

修改并发布 `/home/ubuntu/poster`（PyPI 包名：`poster-server`）代码时，必须严格遵守以下流程：

## 1. 更新前对齐远端
- 动手修改前先执行 `git fetch origin main` 检查远端是否有新提交，避免覆盖已有热修。

## 2. 版本号单一真源
- 每次功能更新或 Bug 修复准备发版时，统一递增 `poster/__init__.py` 中的 `__version__`（遵循语义化版本 `MAJOR.MINOR.PATCH`）。
- `pyproject.toml` 通过 `hatchling` 动态读取 `poster/__init__.py` 的 `__version__`，**严禁**在其他位置重复硬编码版本号。
- **严禁复用已发版版本号**：PyPI 禁止覆盖同一版本号；发版后如需修复，必须递增版本号并打新标签。

## 3. 依赖与资源同步
- 新增或升级 Python 依赖时，必须同步更新 `requirements.txt` 与 `pyproject.toml`。
- 所有需随包分发的非 `.py` 静态资源（如 `poster/assets/`）必须位于 `poster/` 目录内，确保 `uv build` 打包 `.whl` 时自动包含。

## 4. 推送前校验
- 推送前必须确认：
  1. `python3 -m poster --version` 输出与 `poster/__init__.py` 中的 `__version__` 一致；
  2. 单元测试通过：`python3 -m unittest discover -s tests -p "test_*.py"`。

## 5. Git 推送与 PyPI 自动发版流程
1. 提交变更（包含 `poster/__init__.py` 中递增后的 `__version__`）并推送主分支：
   ```bash
   git push origin main
   ```
2. `.github/workflows/publish-pypi.yml` 监听 `main` 分支上 `poster/__init__.py` 的变更（亦支持 GitHub Actions `workflow_dispatch` 手动触发），自动执行：
   - 核验该版本尚未在 PyPI 发布；
   - 运行完整单元测试并 `uv build` 构建 sdist / wheel；
   - 通过 PyPI Trusted Publishing 发布 `poster-server`；
   - 若对应 `v<版本号>` 标签尚不存在，自动创建并推送 `v<版本号>` 标签与 GitHub Release（**无需**单独手打标签去触发工作流）。
3. 核验发版结果：
   - 确认 GitHub Actions `Publish to PyPI` 全部步骤通过；
   - 确认 `https://pypi.org/pypi/poster-server/json` 返回最新版本号且 `.whl` 包含完整静态资源与 CLI 入口（`poster` / `poster-server`）。

## 6. 服务器端升级方式
- 使用 `deploy.sh` 部署的节点：执行 `poster update`（自动完成 SQLite 在线热备 + 拉取代码 + 重启 + 健康校验）。
- 使用 `uv tool` 安装的节点：执行 `uv tool upgrade poster-server` 后重启服务。
