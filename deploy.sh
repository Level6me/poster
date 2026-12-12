#!/usr/bin/env bash
# Poster 服务端一键部署 / 更新 / 卸载脚本（基于 Docker Compose）
#
# 远程一行安装：
#   curl -fsSL https://raw.githubusercontent.com/Level6me/poster/main/deploy.sh | bash -s -- install
#
# 本地用法：
#   ./deploy.sh                  # 打开交互式运维菜单
#   ./deploy.sh install [选项]   # 一键部署安装
#   ./deploy.sh update [选项]    # 一键备份、拉取最新代码并重建重启
#   ./deploy.sh uninstall [选项] # 一键卸载（默认保留数据，加 --purge 彻底清除）
#   ./deploy.sh status|logs|restart|backup

set -Eeuo pipefail

DEFAULT_REPO_URL="${POSTER_REPO_URL:-https://github.com/Level6me/poster.git}"
DEFAULT_BRANCH="${POSTER_BRANCH:-main}"
DEFAULT_INSTALL_DIR="${POSTER_DIR:-/opt/poster}"
CTL_LINK="/usr/local/bin/poster"
LEGACY_CTL_LINK="/usr/local/bin/poster-ctl"

# ---------- 终端输出辅助 ----------
if [[ -t 1 ]]; then
  C_RESET='\033[0m'
  C_RED='\033[0;31m'
  C_GREEN='\033[0;32m'
  C_YELLOW='\033[0;33m'
  C_BLUE='\033[0;34m'
  C_BOLD='\033[1m'
else
  C_RESET='' C_RED='' C_GREEN='' C_YELLOW='' C_BLUE='' C_BOLD=''
fi

info()  { printf "%b[INFO]%b %s\n"  "$C_BLUE"   "$C_RESET" "$*"; }
ok()    { printf "%b[OK]%b %s\n"    "$C_GREEN"  "$C_RESET" "$*"; }
warn()  { printf "%b[WARN]%b %s\n"  "$C_YELLOW" "$C_RESET" "$*" >&2; }
err()   { printf "%b[ERR]%b %s\n"   "$C_RED"    "$C_RESET" "$*" >&2; }
die()   { err "$*"; exit 1; }

# ---------- 权限与环境检测 ----------
SUDO=""
if [[ "${EUID:-$(id -u)}" -ne 0 ]] && command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
fi

run_root() {
  if [[ -n "$SUDO" ]]; then
    sudo "$@"
  else
    "$@"
  fi
}

COMPOSE_CMD=()
detect_compose() {
  if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(docker compose)
  elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE_CMD=(docker-compose)
  elif [[ -n "$SUDO" ]] && sudo docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(sudo docker compose)
  elif [[ -n "$SUDO" ]] && sudo docker-compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(sudo docker-compose)
  else
    die "未检测到 Docker Compose，请先安装 Docker Engine 与 docker-compose-plugin（https://docs.docker.com/engine/install/）。"
  fi
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "缺少依赖命令：$1，请先安装后重试。"
}

# 解析脚本自身所在目录（兼容 curl | bash 无脚本路径场景）
detect_project_dir() {
  local explicit_dir="${1:-}"
  if [[ -n "$explicit_dir" ]]; then
    echo "$explicit_dir"
    return
  fi
  if [[ -f "./compose.yaml" && -d "./poster" ]]; then
    pwd
    return
  fi
  local src="${BASH_SOURCE[0]:-}"
  if [[ -n "$src" && -e "$src" ]]; then
    local resolved="$src"
    if command -v readlink >/dev/null 2>&1; then
      resolved="$(readlink -f "$src" 2>/dev/null || echo "$src")"
    fi
    local script_dir
    script_dir="$(cd "$(dirname "$resolved")" && pwd)"
    if [[ -f "$script_dir/compose.yaml" && -d "$script_dir/poster" ]]; then
      echo "$script_dir"
      return
    fi
  fi
  echo "$DEFAULT_INSTALL_DIR"
}

gen_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 24 | tr -d '/+=' | head -c 24
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets; print(secrets.token_urlsafe(18))'
  else
    tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24
  fi
}

read_env_val() {
  local file="$1" key="$2" default_val="${3:-}"
  if [[ -f "$file" ]]; then
    local line
    line="$(grep -E "^${key}=" "$file" | tail -n 1 || true)"
    if [[ -n "$line" ]]; then
      local val="${line#*=}"
      val="${val%\"}"
      val="${val#\"}"
      val="${val%\'}"
      val="${val#\'}"
      echo "$val"
      return
    fi
  fi
  echo "$default_val"
}

is_tty() {
  [[ -t 0 && -t 1 ]]
}

confirm_prompt() {
  local prompt="$1" default_yes="${2:-false}"
  if [[ "$AUTO_YES" == "true" ]]; then
    return 0
  fi
  if ! is_tty; then
    [[ "$default_yes" == "true" ]]
    return
  fi
  local suffix="[y/N]"
  [[ "$default_yes" == "true" ]] && suffix="[Y/n]"
  local ans=""
  read -r -p "$prompt $suffix " ans || true
  if [[ -z "$ans" ]]; then
    [[ "$default_yes" == "true" ]]
    return
  fi
  [[ "$ans" =~ ^[Yy]$ ]]
}

fix_data_permissions() {
  local dir="$1"
  mkdir -p "$dir/data" "$dir/data/backups"
  if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    chown -R 1000:1000 "$dir/data"
  elif [[ -n "$SUDO" ]]; then
    sudo chown -R 1000:1000 "$dir/data" || warn "无法自动调整 $dir/data 属主为 1000:1000，如容器提示权限不足请手动执行：sudo chown -R 1000:1000 $dir/data"
  else
    warn "当前非 root 且无 sudo，请确保 $dir/data 对 uid 1000 可写。"
  fi
  if [[ -f "$dir/data/apns_auth_key.p8" ]]; then
    run_root chown 1000:1000 "$dir/data/apns_auth_key.p8" 2>/dev/null || true
    run_root chmod 400 "$dir/data/apns_auth_key.p8" 2>/dev/null || true
  fi
}

install_ctl_symlink() {
  local dir="$1"
  local target="$dir/deploy.sh"
  [[ -f "$target" ]] || return 0
  chmod +x "$target" 2>/dev/null || true
  if [[ -w "$(dirname "$CTL_LINK")" ]]; then
    ln -sf "$target" "$CTL_LINK"
    [[ -L "$LEGACY_CTL_LINK" ]] && rm -f "$LEGACY_CTL_LINK" || true
    ok "已安装快捷运维命令：$CTL_LINK（在任意目录可执行 poster update / status / logs）"
  elif [[ -n "$SUDO" ]]; then
    if sudo ln -sf "$target" "$CTL_LINK" 2>/dev/null; then
      [[ -L "$LEGACY_CTL_LINK" ]] && sudo rm -f "$LEGACY_CTL_LINK" 2>/dev/null || true
      ok "已安装快捷运维命令：$CTL_LINK（在任意目录可执行 poster update / status / logs）"
    fi
  fi
}

wait_for_health() {
  local dir="$1"
  local bind_host bind_port probe_host
  bind_host="$(read_env_val "$dir/.env" "POSTER_BIND_HOST" "127.0.0.1")"
  bind_port="$(read_env_val "$dir/.env" "POSTER_BIND_PORT" "8095")"
  probe_host="$bind_host"
  if [[ "$probe_host" == "0.0.0.0" || "$probe_host" == "::" || -z "$probe_host" ]]; then
    probe_host="127.0.0.1"
  fi
  local url="http://${probe_host}:${bind_port}/health"
  info "正在等待服务端健康检查就绪：$url"
  local i
  for i in $(seq 1 30); do
    if command -v curl >/dev/null 2>&1; then
      if curl -fsS --noproxy '*' --max-time 2 "$url" >/dev/null 2>&1; then
        ok "健康检查通过（${url}）"
        return 0
      fi
    elif command -v python3 >/dev/null 2>&1; then
      if python3 -c "import urllib.request; urllib.request.build_opener(urllib.request.ProxyHandler({})).open('$url', timeout=2)" >/dev/null 2>&1; then
        ok "健康检查通过（${url}）"
        return 0
      fi
    fi
    sleep 1
  done
  err "健康检查在 30 秒内未就绪，最近容器日志如下："
  (cd "$dir" && "${COMPOSE_CMD[@]}" logs --tail=40 poster) || true
  return 1
}

backup_data() {
  local dir="$1"
  local db_file="$dir/data/poster.db"
  local backup_dir="$dir/data/backups"
  mkdir -p "$backup_dir"
  local ts
  ts="$(date +%Y%m%d-%H%M%S)"
  if [[ -f "$db_file" ]]; then
    local out_db="$backup_dir/poster-${ts}.db"
    if command -v sqlite3 >/dev/null 2>&1; then
      sqlite3 "$db_file" ".backup '$out_db'"
    else
      cp -a "$db_file" "$out_db"
    fi
    ok "数据库已备份：$out_db"
    # 仅保留最近 5 份自动备份，防止磁盘无限增长（兼容 Linux 与 macOS）
    while IFS= read -r old_backup; do
      [[ -n "$old_backup" ]] && rm -f "$old_backup"
    done < <(ls -1t "$backup_dir"/poster-*.db 2>/dev/null | tail -n +6 || true)
  else
    info "未发现 $db_file，跳过数据库备份。"
  fi
  if [[ "${FULL_BACKUP:-false}" == "true" && -d "$dir/data/media" ]]; then
    local out_media="$backup_dir/media-${ts}.tar.gz"
    tar -czf "$out_media" -C "$dir/data" media
    ok "媒体目录已归档：$out_media"
  fi
}

setup_env_file() {
  local dir="$1"
  local env_file="$dir/.env"
  if [[ -f "$env_file" ]]; then
    info "检测到已有配置文件：$env_file（保留现有配置）"
    chmod 600 "$env_file" 2>/dev/null || true
    return 0
  fi

  local bind_host="${POSTER_BIND_HOST:-127.0.0.1}"
  local bind_port="${POSTER_BIND_PORT:-8095}"
  local admin_pass="${POSTER_ADMIN_PASSWORD:-}"
  local trusted_proxies="${POSTER_TRUSTED_PROXIES:-127.0.0.1,172.16.0.0/12}"
  local vapid_subject="${POSTER_VAPID_SUBJECT:-mailto:ops@poster.app}"

  if [[ "$AUTO_YES" != "true" ]] && is_tty; then
    echo ""
    printf "%b=== 初始化 Poster 服务端配置（直接回车采用默认值） ===%b\n" "$C_BOLD" "$C_RESET"
    local input=""
    read -r -p "宿主机监听地址 [默认 ${bind_host}，反代部署建议保持 127.0.0.1]: " input || true
    [[ -n "$input" ]] && bind_host="$input"

    input=""
    read -r -p "宿主机监听端口 [默认 ${bind_port}]: " input || true
    [[ -n "$input" ]] && bind_port="$input"

    input=""
    read -r -p "管理员密码 [留空自动生成 24 位高强度随机密码]: " input || true
    [[ -n "$input" ]] && admin_pass="$input"

    input=""
    read -r -p "可信反向代理网段 [默认 ${trusted_proxies}]: " input || true
    [[ -n "$input" ]] && trusted_proxies="$input"

    input=""
    read -r -p "Web Push VAPID 联系邮箱 [默认 ${vapid_subject}]: " input || true
    [[ -n "$input" ]] && vapid_subject="$input"
  fi

  local generated_pass="false"
  if [[ -z "$admin_pass" ]]; then
    admin_pass="$(gen_password)"
    generated_pass="true"
  fi

  cat >"$env_file" <<EOF
# Poster 服务端生产配置（由 deploy.sh 自动生成）
POSTER_BIND_HOST=${bind_host}
POSTER_BIND_PORT=${bind_port}
POSTER_ADMIN_PASSWORD=${admin_pass}
POSTER_TRUSTED_PROXIES=${trusted_proxies}
POSTER_VAPID_SUBJECT=${vapid_subject}

# 公开访问控制（生产默认留空，仅凭管理密码或设备 Push Key 访问）
POSTER_ALLOW_PUBLIC=
POSTER_ALLOW_PUBLIC_WRITES=

# 可选：iOS 原生 APNs 推送配置（将 .p8 私钥放入 ./data/apns_auth_key.p8）
POSTER_APNS_KEY_PATH=/data/apns_auth_key.p8
POSTER_APNS_KEY_ID=
POSTER_APNS_TEAM_ID=
POSTER_APNS_BUNDLE_ID=me.level6.poster.ios
POSTER_APNS_USE_SANDBOX=0
POSTER_APNS_CRITICAL_ALERTS=0

# 可选：媒体存储与过期策略
POSTER_MEDIA_MAX_MB=1024
POSTER_MEDIA_TTL_SECONDS=0
POSTER_MEDIA_BURN_AFTER_READ_SECONDS=0
EOF
  chmod 600 "$env_file"
  ok "已生成配置文件：$env_file（权限已收敛为 600）"
  if [[ "$generated_pass" == "true" ]]; then
    warn "已自动生成随机管理员密码，请查看 $env_file 中的 POSTER_ADMIN_PASSWORD 并妥善保存。"
  fi
}

# ---------- 子命令实现 ----------
cmd_install() {
  require_cmd git
  require_cmd docker
  detect_compose

  local dir="$TARGET_DIR"
  info "目标安装目录：$dir"

  if [[ -f "$dir/compose.yaml" && -d "$dir/poster" ]]; then
    info "目录已存在 Poster 源码，跳过克隆。"
  else
    if [[ -e "$dir" && -n "$(ls -A "$dir" 2>/dev/null || true)" ]]; then
      die "目标目录 $dir 非空且不是 Poster 仓库，请使用 --dir 指定其他目录。"
    fi
    info "正在克隆 Poster 仓库（分支：${BRANCH}）..."
    if [[ ! -d "$(dirname "$dir")" ]]; then
      run_root mkdir -p "$(dirname "$dir")"
    fi
    if [[ -w "$(dirname "$dir")" ]]; then
      git clone --branch "$BRANCH" "$REPO_URL" "$dir"
    else
      run_root mkdir -p "$dir"
      run_root chown -R "$(id -u):$(id -g)" "$dir"
      git clone --branch "$BRANCH" "$REPO_URL" "$dir"
    fi
  fi

  setup_env_file "$dir"
  fix_data_permissions "$dir"

  info "正在构建并启动 Poster 容器..."
  (cd "$dir" && "${COMPOSE_CMD[@]}" up -d --build --remove-orphans)

  wait_for_health "$dir"
  install_ctl_symlink "$dir"

  local bind_host bind_port
  bind_host="$(read_env_val "$dir/.env" "POSTER_BIND_HOST" "127.0.0.1")"
  bind_port="$(read_env_val "$dir/.env" "POSTER_BIND_PORT" "8095")"
  echo ""
  ok "Poster 服务端安装完成！"
  printf "  - 安装目录：%s\n" "$dir"
  printf "  - 监听地址：http://%s:%s\n" "$bind_host" "$bind_port"
  printf "  - 配置文件：%s/.env（修改后执行 %s restart 生效）\n" "$dir" "$dir/deploy.sh"
  printf "  - 一键更新：%s update\n" "$dir/deploy.sh"
  printf "  - 一键卸载：%s uninstall\n" "$dir/deploy.sh"
}

cmd_update() {
  require_cmd git
  require_cmd docker
  detect_compose

  local dir="$TARGET_DIR"
  [[ -f "$dir/compose.yaml" && -d "$dir/.git" ]] || die "未在 $dir 找到已安装的 Poster Git 仓库，请用 --dir 指定安装目录或先执行 install。"

  local before_sha after_sha
  before_sha="$(git -C "$dir" rev-parse --short HEAD)"
  info "当前版本：$before_sha（目录：$dir）"

  if [[ "$NO_BACKUP" != "true" ]]; then
    backup_data "$dir"
  fi

  info "正在从 origin/${BRANCH} 拉取最新代码..."
  git -C "$dir" fetch origin "$BRANCH"
  if [[ "$FORCE_UPDATE" == "true" ]]; then
    warn "已启用 --force，将强制重置工作区代码至 origin/${BRANCH}（不触碰 ./data 与 .env）。"
    git -C "$dir" reset --hard "origin/${BRANCH}"
  else
    if ! git -C "$dir" diff --quiet || ! git -C "$dir" diff --cached --quiet; then
      die "检测到 $dir 存在本地未提交修改，请先处理，或使用 --force 强制同步至 origin/${BRANCH}。"
    fi
    git -C "$dir" pull --ff-only origin "$BRANCH"
  fi

  after_sha="$(git -C "$dir" rev-parse --short HEAD)"
  fix_data_permissions "$dir"

  info "正在重新构建并重启 Poster 容器..."
  (cd "$dir" && "${COMPOSE_CMD[@]}" up -d --build --remove-orphans)

  if wait_for_health "$dir"; then
    install_ctl_symlink "$dir"
    if [[ "$before_sha" == "$after_sha" ]]; then
      ok "Poster 已完成重建并健康运行（代码已是最新：$after_sha）。"
    else
      ok "Poster 已成功升级：${before_sha} -> ${after_sha}"
      git -C "$dir" log --oneline "${before_sha}..${after_sha}" | sed 's/^/  • /'
    fi
  else
    err "升级后健康检查失败！如需快速回滚，可执行："
    err "  cd $dir && git checkout $before_sha && ${COMPOSE_CMD[*]} up -d --build"
    exit 1
  fi
}

cmd_uninstall() {
  require_cmd docker
  detect_compose

  local dir="$TARGET_DIR"
  [[ -d "$dir" ]] || die "安装目录不存在：$dir"

  warn "即将卸载 Poster 服务端（目录：$dir）"
  if [[ "$PURGE_DATA" == "true" ]]; then
    warn "已指定 --purge：将同时永久删除 $dir/data 数据库/媒体、.env 与整个目录！"
  else
    info "默认保留 $dir/data 数据目录与 .env 配置（如需彻底清空请追加 --purge）。"
  fi

  if ! confirm_prompt "确认继续卸载 Poster 服务端？" false; then
    info "已取消卸载。"
    return 0
  fi

  if [[ -f "$dir/compose.yaml" ]]; then
    info "正在停止并移除容器与网络..."
    if [[ "$REMOVE_IMAGE" == "true" ]]; then
      (cd "$dir" && "${COMPOSE_CMD[@]}" down --remove-orphans --rmi local) || true
    else
      (cd "$dir" && "${COMPOSE_CMD[@]}" down --remove-orphans) || true
    fi
  fi

  if [[ -L "$CTL_LINK" ]]; then
    run_root rm -f "$CTL_LINK" 2>/dev/null || rm -f "$CTL_LINK" 2>/dev/null || true
    ok "已移除快捷命令：$CTL_LINK"
  fi
  if [[ -L "$LEGACY_CTL_LINK" ]]; then
    run_root rm -f "$LEGACY_CTL_LINK" 2>/dev/null || rm -f "$LEGACY_CTL_LINK" 2>/dev/null || true
  fi

  if [[ "$PURGE_DATA" == "true" ]]; then
    if [[ "$dir" == "/" || "$dir" == "/opt" || "$dir" == "$HOME" ]]; then
      die "安全保护：拒绝删除高危路径 $dir"
    fi
    if confirm_prompt "再次确认：永久删除 $dir 下全部数据与代码（不可恢复）？" false; then
      run_root rm -rf "$dir"
      ok "已彻底删除目录与全部数据：$dir"
    else
      info "已跳过删除目录，保留 $dir。"
    fi
  else
    ok "Poster 容器已卸载，数据与配置仍安全保留在：$dir/data 与 $dir/.env"
  fi
}

cmd_status() {
  require_cmd docker
  detect_compose
  local dir="$TARGET_DIR"
  [[ -f "$dir/compose.yaml" ]] || die "未在 $dir 找到 compose.yaml。"
  if [[ -d "$dir/.git" ]]; then
    printf "代码版本：%s (%s)\n" "$(git -C "$dir" rev-parse --short HEAD)" "$(git -C "$dir" log -1 --format=%s)"
  fi
  (cd "$dir" && "${COMPOSE_CMD[@]}" ps)
  local bind_host bind_port probe_host
  bind_host="$(read_env_val "$dir/.env" "POSTER_BIND_HOST" "127.0.0.1")"
  bind_port="$(read_env_val "$dir/.env" "POSTER_BIND_PORT" "8095")"
  probe_host="$bind_host"
  [[ "$probe_host" == "0.0.0.0" || "$probe_host" == "::" ]] && probe_host="127.0.0.1"
  if command -v curl >/dev/null 2>&1; then
    printf "健康检查："
    curl -fsS --noproxy '*' --max-time 3 "http://${probe_host}:${bind_port}/health" || echo "未响应"
    echo ""
  fi
}

cmd_logs() {
  require_cmd docker
  detect_compose
  local dir="$TARGET_DIR"
  [[ -f "$dir/compose.yaml" ]] || die "未在 $dir 找到 compose.yaml。"
  (cd "$dir" && "${COMPOSE_CMD[@]}" logs -f --tail=100 poster)
}

cmd_restart() {
  require_cmd docker
  detect_compose
  local dir="$TARGET_DIR"
  [[ -f "$dir/compose.yaml" ]] || die "未在 $dir 找到 compose.yaml。"
  fix_data_permissions "$dir"
  (cd "$dir" && "${COMPOSE_CMD[@]}" up -d --force-recreate)
  wait_for_health "$dir"
}

cmd_backup() {
  local dir="$TARGET_DIR"
  [[ -d "$dir/data" ]] || die "未找到数据目录：$dir/data"
  FULL_BACKUP="true" backup_data "$dir"
}

show_help() {
  cat <<'EOF'
Poster 服务端一键部署 / 更新 / 卸载脚本

用法：
  ./deploy.sh <命令> [选项]

命令：
  install     一键克隆/初始化配置、修正权限、构建启动并验证健康检查
  update      自动备份数据库、拉取最新代码、重新构建重启并验证健康检查
  uninstall   停止并移除容器（默认保留 ./data 与 .env，加 --purge 彻底清除）
  status      查看代码版本、容器运行状态与 /health 探针
  logs        查看服务端实时日志
  restart     重启服务端并验证健康检查
  backup      手动执行 SQLite 热备与媒体目录归档
  help        显示本帮助信息

通用选项：
  -d, --dir <路径>       指定安装目录（默认自动识别当前目录，否则 /opt/poster）
  -b, --branch <分支>    指定 Git 分支（默认 main）
  --repo <URL>           指定 Git 仓库地址（默认 https://github.com/Level6me/poster.git）
  -y, --yes              非交互模式，跳过确认并采用默认值
  --force                update 时强制同步至远端分支（丢弃本地代码修改，保留 data/.env）
  --no-backup            update 时跳过自动数据库备份
  --purge                uninstall 时彻底删除数据目录、.env 与安装目录
  --keep-image           uninstall 时保留本地构建的 Docker 镜像

示例：
  # 远端服务器一行全新安装
  curl -fsSL https://raw.githubusercontent.com/Level6me/poster/main/deploy.sh | bash -s -- install

  # 全自动无交互更新（适合脚本/定时运维）
  ./deploy.sh update -y

  # 卸载容器但保留数据
  ./deploy.sh uninstall -y

  # 彻底卸载并清空全部数据
  ./deploy.sh uninstall --purge
EOF
}

interactive_menu() {
  printf "\n%b========== Poster 服务端一键运维面板 ==========%b\n" "$C_BOLD" "$C_RESET"
  printf "  当前目标目录：%s\n\n" "$TARGET_DIR"
  echo "  1) 一键部署安装 (install)"
  echo "  2) 一键更新升级 (update)"
  echo "  3) 查看运行状态 (status)"
  echo "  4) 查看实时日志 (logs)"
  echo "  5) 重启服务端   (restart)"
  echo "  6) 手动备份数据 (backup)"
  echo "  7) 卸载服务端   (uninstall，保留数据)"
  echo "  8) 彻底卸载清空 (uninstall --purge)"
  echo "  0) 退出"
  echo ""
  local choice=""
  read -r -p "请选择操作 [0-8]: " choice || exit 0
  case "$choice" in
    1) cmd_install ;;
    2) cmd_update ;;
    3) cmd_status ;;
    4) cmd_logs ;;
    5) cmd_restart ;;
    6) cmd_backup ;;
    7) cmd_uninstall ;;
    8) PURGE_DATA="true"; cmd_uninstall ;;
    0) exit 0 ;;
    *) die "无效选项：$choice" ;;
  esac
}

# ---------- 参数解析 ----------
ACTION=""
EXPLICIT_DIR=""
BRANCH="$DEFAULT_BRANCH"
REPO_URL="$DEFAULT_REPO_URL"
AUTO_YES="false"
FORCE_UPDATE="false"
NO_BACKUP="false"
PURGE_DATA="false"
REMOVE_IMAGE="true"

while [[ $# -gt 0 ]]; do
  case "$1" in
    install|update|uninstall|status|logs|restart|backup|help)
      [[ -z "$ACTION" ]] && ACTION="$1" || die "重复的命令参数：$1"
      shift
      ;;
    -h|--help)
      ACTION="help"
      shift
      ;;
    -d|--dir)
      [[ $# -ge 2 ]] || die "--dir 需要提供路径参数"
      EXPLICIT_DIR="$2"
      shift 2
      ;;
    -b|--branch)
      [[ $# -ge 2 ]] || die "--branch 需要提供分支名"
      BRANCH="$2"
      shift 2
      ;;
    --repo)
      [[ $# -ge 2 ]] || die "--repo 需要提供仓库地址"
      REPO_URL="$2"
      shift 2
      ;;
    -y|--yes)
      AUTO_YES="true"
      shift
      ;;
    --force)
      FORCE_UPDATE="true"
      shift
      ;;
    --no-backup)
      NO_BACKUP="true"
      shift
      ;;
    --purge)
      PURGE_DATA="true"
      shift
      ;;
    --keep-image)
      REMOVE_IMAGE="false"
      shift
      ;;
    *)
      die "未知参数：$1（执行 ./deploy.sh --help 查看帮助）"
      ;;
  esac
done

TARGET_DIR="$(detect_project_dir "$EXPLICIT_DIR")"

case "$ACTION" in
  help)      show_help ;;
  install)   cmd_install ;;
  update)    cmd_update ;;
  uninstall) cmd_uninstall ;;
  status)    cmd_status ;;
  logs)      cmd_logs ;;
  restart)   cmd_restart ;;
  backup)    cmd_backup ;;
  "")
    if is_tty; then
      interactive_menu
    else
      show_help
    fi
    ;;
esac
