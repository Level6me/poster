#!/usr/bin/env bash
# Poster 服务端一键部署 / 更新 / 卸载脚本
# 支持 4 种部署方式：
#   - docker  : Docker Compose 容器部署（默认，环境隔离与安全加固）
#   - systemd : Python venv + systemd 裸机托管（无 Docker、极省内存、更新秒生效）
#   - uv      : uv + systemd 裸机托管（自动管理独立 Python 3.13）
#   - pm2     : Python venv/uv + PM2 进程托管（适合已有 PM2 运维环境）
#
# 远程一行安装：
#   curl -fsSL https://raw.githubusercontent.com/Level6me/poster/main/deploy.sh | bash -s -- install
#
# 本地用法：
#   ./deploy.sh                           # 打开交互式运维菜单
#   ./deploy.sh install [--mode <模式>]   # 一键部署安装（不指定 --mode 时交互选择）
#   ./deploy.sh update [选项]             # 一键备份、拉取最新代码并重启生效
#   ./deploy.sh uninstall [选项]          # 一键卸载（默认保留数据，加 --purge 彻底清除）
#   ./deploy.sh status|logs|restart|backup

set -Eeuo pipefail

DEFAULT_REPO_URL="${POSTER_REPO_URL:-https://github.com/Level6me/poster.git}"
DEFAULT_BRANCH="${POSTER_BRANCH:-main}"
DEFAULT_INSTALL_DIR="${POSTER_DIR:-/opt/poster}"
CTL_LINK="/usr/local/bin/poster"
LEGACY_CTL_LINK="/usr/local/bin/poster-ctl"
SYSTEMD_SERVICE_NAME="poster"
SYSTEMD_UNIT_FILE="/etc/systemd/system/${SYSTEMD_SERVICE_NAME}.service"
PM2_APP_NAME="poster"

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
warn()  { printf "%b[WARN]%b %s\n" "$C_YELLOW" "$C_RESET" "$*" >&2; }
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
    die "未检测到 Docker Compose，请先安装 Docker Engine 与 docker-compose-plugin（或改用 --mode systemd / uv / pm2 无 Docker 部署）。"
  fi
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "缺少依赖命令：$1，请先安装后重试。"
}

validate_mode() {
  local m="$1"
  case "$m" in
    docker|systemd|uv|pm2) return 0 ;;
    *) die "不支持的部署模式：$m（可选值：docker | systemd | uv | pm2）" ;;
  esac
}

mode_label() {
  case "$1" in
    docker)  echo "Docker Compose 容器部署" ;;
    systemd) echo "Python venv + systemd 裸机部署" ;;
    uv)      echo "uv + systemd 裸机部署（自动 Python 3.13）" ;;
    pm2)     echo "PM2 进程托管部署" ;;
    *)       echo "$1" ;;
  esac
}

# 解析脚本自身所在目录（兼容软链与 curl | bash 场景）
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

write_env_val() {
  local file="$1" key="$2" val="$3"
  [[ -f "$file" ]] || return 0
  if grep -qE "^${key}=" "$file"; then
    local tmp="${file}.tmp.$$"
    awk -v k="$key" -v v="$val" '
      BEGIN { FS="=" }
      $1 == k { print k "=" v; next }
      { print }
    ' "$file" >"$tmp"
    mv "$tmp" "$file"
  else
    printf "\n%s=%s\n" "$key" "$val" >>"$file"
  fi
  chmod 600 "$file" 2>/dev/null || true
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

# 自动识别当前目录已部署模式（显式 --mode > .env 记录 > 宿主机探测 > docker）
detect_active_mode() {
  local dir="$1"
  if [[ -n "$DEPLOY_MODE" ]]; then
    validate_mode "$DEPLOY_MODE"
    echo "$DEPLOY_MODE"
    return
  fi
  local env_mode
  env_mode="$(read_env_val "$dir/.env" "POSTER_DEPLOY_MODE" "")"
  if [[ -n "$env_mode" ]]; then
    validate_mode "$env_mode"
    echo "$env_mode"
    return
  fi
  if [[ -f "$SYSTEMD_UNIT_FILE" ]] && grep -q "$dir" "$SYSTEMD_UNIT_FILE" 2>/dev/null; then
    echo "systemd"
    return
  fi
  if command -v pm2 >/dev/null 2>&1 && pm2 describe "$PM2_APP_NAME" >/dev/null 2>&1; then
    echo "pm2"
    return
  fi
  echo "docker"
}

choose_install_mode() {
  if [[ -n "$DEPLOY_MODE" ]]; then
    validate_mode "$DEPLOY_MODE"
    echo "$DEPLOY_MODE"
    return
  fi
  local existing_mode
  existing_mode="$(read_env_val "$TARGET_DIR/.env" "POSTER_DEPLOY_MODE" "")"
  if [[ -n "$existing_mode" && "$AUTO_YES" == "true" ]]; then
    validate_mode "$existing_mode"
    echo "$existing_mode"
    return
  fi
  if [[ "$AUTO_YES" == "true" ]] || ! is_tty; then
    echo "${POSTER_DEPLOY_MODE:-docker}"
    return
  fi

  echo "" >&2
  printf "%b=== 请选择 Poster 服务端部署方式 ===%b\n" "$C_BOLD" "$C_RESET" >&2
  echo "  1) Docker Compose 容器部署（推荐：环境隔离、安全加固）  [docker]" >&2
  echo "  2) Python venv + systemd 裸机部署（省内存、更新秒生效） [systemd]" >&2
  echo "  3) uv + systemd 裸机部署（自动拉取独立 Python 3.13）    [uv]" >&2
  echo "  4) PM2 进程托管（适合已有 Node/PM2 运维面板）           [pm2]" >&2
  echo "" >&2
  local choice=""
  read -r -p "请选择部署方式 [1-4，默认 1]: " choice || true
  case "${choice:-1}" in
    1|docker)  echo "docker" ;;
    2|systemd) echo "systemd" ;;
    3|uv)      echo "uv" ;;
    4|pm2)     echo "pm2" ;;
    *) die "无效的部署方式选项：$choice" ;;
  esac
}

fix_data_permissions() {
  local dir="$1" mode="${2:-docker}"
  mkdir -p "$dir/data" "$dir/data/backups"
  if [[ "$mode" == "docker" ]]; then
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
  else
    if [[ -f "$dir/data/apns_auth_key.p8" ]]; then
      chmod 400 "$dir/data/apns_auth_key.p8" 2>/dev/null || true
    fi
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
  local dir="$1" mode="${2:-docker}"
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
  err "健康检查在 30 秒内未就绪，最近日志如下："
  case "$mode" in
    docker)
      (cd "$dir" && "${COMPOSE_CMD[@]}" logs --tail=40 poster) || true
      ;;
    systemd|uv)
      run_root journalctl -u "$SYSTEMD_SERVICE_NAME" -n 40 --no-pager || true
      ;;
    pm2)
      pm2 logs "$PM2_APP_NAME" --lines 40 --nostream || true
      ;;
  esac
  return 1
}

backup_data() {
  local dir="$1"
  local db_file="$dir/data/poster.db"
  local backup_dir="$dir/data/backups"
  mkdir -p "$backup_dir"
  chmod 700 "$backup_dir" 2>/dev/null || true
  local backup_pass="${POSTER_BACKUP_PASSPHRASE:-}"
  if [[ -z "$backup_pass" && -f "$dir/.env" ]]; then
    backup_pass="$(grep -E '^POSTER_BACKUP_PASSPHRASE=' "$dir/.env" 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d '\r' || true)"
    backup_pass="${backup_pass#\"}"
    backup_pass="${backup_pass%\"}"
    backup_pass="${backup_pass#\'}"
    backup_pass="${backup_pass%\'}"
  fi
  local ts
  ts="$(date +%Y%m%d-%H%M%S)"
  if [[ -f "$db_file" ]]; then
    local out_db="$backup_dir/poster-${ts}.db"
    if command -v sqlite3 >/dev/null 2>&1; then
      sqlite3 "$db_file" ".backup '$out_db'"
    elif [[ -x "$dir/.venv/bin/python" ]]; then
      "$dir/.venv/bin/python" -c "import sqlite3; s=sqlite3.connect('$db_file'); d=sqlite3.connect('$out_db'); s.backup(d); d.close(); s.close()"
    elif command -v python3 >/dev/null 2>&1; then
      python3 -c "import sqlite3; s=sqlite3.connect('$db_file'); d=sqlite3.connect('$out_db'); s.backup(d); d.close(); s.close()"
    else
      cp -a "$db_file" "$out_db"
    fi
    chmod 600 "$out_db" 2>/dev/null || true
    if [[ -n "$backup_pass" ]] && command -v openssl >/dev/null 2>&1; then
      local enc_db="${out_db}.enc"
      POSTER_BACKUP_PASSPHRASE="$backup_pass" openssl enc -aes-256-cbc -pbkdf2 -iter 100000 -salt \
        -in "$out_db" -out "$enc_db" -pass env:POSTER_BACKUP_PASSPHRASE
      chmod 600 "$enc_db" 2>/dev/null || true
      rm -f "$out_db"
      ok "数据库已加密备份：$enc_db"
    else
      ok "数据库已备份：$out_db（权限 600；配置 POSTER_BACKUP_PASSPHRASE 可开启 AES-256 加密）"
    fi
    while IFS= read -r old_backup; do
      [[ -n "$old_backup" ]] && rm -f "$old_backup"
    done < <(ls -1t "$backup_dir"/poster-*.db "$backup_dir"/poster-*.db.enc 2>/dev/null | tail -n +6 || true)
  else
    info "未发现 $db_file，跳过数据库备份。"
  fi
  if [[ "${FULL_BACKUP:-false}" == "true" && -d "$dir/data/media" ]]; then
    local out_media="$backup_dir/media-${ts}.tar.gz"
    tar -czf "$out_media" -C "$dir/data" media
    chmod 600 "$out_media" 2>/dev/null || true
    if [[ -n "$backup_pass" ]] && command -v openssl >/dev/null 2>&1; then
      local enc_media="${out_media}.enc"
      POSTER_BACKUP_PASSPHRASE="$backup_pass" openssl enc -aes-256-cbc -pbkdf2 -iter 100000 -salt \
        -in "$out_media" -out "$enc_media" -pass env:POSTER_BACKUP_PASSPHRASE
      chmod 600 "$enc_media" 2>/dev/null || true
      rm -f "$out_media"
      ok "媒体目录已加密归档：$enc_media"
    else
      ok "媒体目录已归档：$out_media（权限 600）"
    fi
  fi
}

normalize_domain_input() {
  local raw="${1:-}"
  raw="${raw#https://}"
  raw="${raw#http://}"
  raw="${raw%%/*}"
  raw="${raw%%:*}"
  printf '%s' "$raw" | tr '[:upper:]' '[:lower:]' | sed 's/\.$//'
}

setup_env_file() {
  local dir="$1" mode="${2:-docker}"
  local env_file="$dir/.env"
  if [[ -f "$env_file" ]]; then
    info "检测到已有配置文件：$env_file（保留现有配置）"
    write_env_val "$env_file" "POSTER_DEPLOY_MODE" "$mode"
    if [[ -n "${SERVER_DOMAIN:-}" ]]; then
      local norm_domain
      norm_domain="$(normalize_domain_input "$SERVER_DOMAIN")"
      [[ -n "$norm_domain" ]] && write_env_val "$env_file" "POSTER_DOMAIN" "$norm_domain"
    fi
    chmod 600 "$env_file" 2>/dev/null || true
    return 0
  fi

  local server_domain
  server_domain="$(normalize_domain_input "${SERVER_DOMAIN:-${POSTER_DOMAIN:-}}")"
  local bind_host="${POSTER_BIND_HOST:-127.0.0.1}"
  local bind_port="${POSTER_BIND_PORT:-8095}"
  local auth_mode="${POSTER_AUTH_MODE:-passkey_only}"

  if [[ -z "$server_domain" && "$AUTO_YES" != "true" ]] && is_tty; then
    echo ""
    printf "%b=== Poster 极简初始化（仅需填入服务端域名） ===%b\n" "$C_BOLD" "$C_RESET"
    local input=""
    read -r -p "服务端访问域名（如 poster.example.com）: " input || true
    server_domain="$(normalize_domain_input "$input")"
  fi

  cat >"$env_file" <<EOF
# Poster 服务端配置（极简模式：仅需填入 POSTER_DOMAIN，其余均已内置最优默认）
POSTER_DOMAIN=${server_domain}
POSTER_DEPLOY_MODE=${mode}
POSTER_BIND_HOST=${bind_host}
POSTER_BIND_PORT=${bind_port}
POSTER_AUTH_MODE=${auth_mode}
EOF
  chmod 600 "$env_file"
  ok "已生成配置文件：$env_file（权限已收敛为 600）"
  if [[ -n "$server_domain" ]]; then
    ok "访问域名：https://${server_domain}（已自动启用 Passkey 无密码认证、反代信任与官方 APNs 中继）"
  else
    warn "暂未填写 POSTER_DOMAIN，可稍后在 $env_file 中补充 POSTER_DOMAIN=你的域名 并执行 poster restart。"
  fi
}

# ---------- 裸机 Python 运行时与启动器 ----------
ensure_uv_installed() {
  if command -v uv >/dev/null 2>&1; then
    return 0
  fi
  if [[ -x "$HOME/.local/bin/uv" ]]; then
    export PATH="$HOME/.local/bin:$PATH"
    return 0
  fi
  if [[ -x "/root/.local/bin/uv" ]]; then
    export PATH="/root/.local/bin:$PATH"
    return 0
  fi
  require_cmd curl
  info "未检测到 uv，正在安装 uv..."
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:/root/.local/bin:$PATH"
  command -v uv >/dev/null 2>&1 || die "uv 安装后仍未在 PATH 中找到，请手动检查 ~/.local/bin/uv。"
}

check_python_version() {
  require_cmd python3
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
    || die "当前 python3 版本低于 3.10（$(python3 --version 2>&1)），请升级 Python 或改用 --mode uv / docker。"
}

setup_python_env() {
  local dir="$1" mode="$2"
  local venv_dir="$dir/.venv"
  local req_file="$dir/requirements.txt"
  [[ -f "$req_file" ]] || die "未找到依赖清单：$req_file"

  if [[ "$mode" == "uv" ]] || { [[ "$mode" == "pm2" ]] && command -v uv >/dev/null 2>&1; }; then
    ensure_uv_installed
    if [[ ! -x "$venv_dir/bin/python" ]]; then
      info "正在通过 uv 创建独立 Python 3.13 虚拟环境：$venv_dir"
      uv venv --python 3.13 "$venv_dir"
    fi
    info "正在通过 uv 安装/同步依赖..."
    uv pip install --python "$venv_dir/bin/python" -r "$req_file"
  else
    check_python_version
    if [[ ! -x "$venv_dir/bin/python" ]]; then
      info "正在创建 Python 虚拟环境：$venv_dir"
      python3 -m venv "$venv_dir" || die "创建虚拟环境失败，Debian/Ubuntu 请先安装 python3-venv。"
    fi
    info "正在通过 pip 安装/同步依赖..."
    "$venv_dir/bin/pip" install --quiet --upgrade pip >/dev/null 2>&1 || true
    "$venv_dir/bin/pip" install --no-cache-dir -r "$req_file"
  fi
  ok "Python 运行环境就绪：$venv_dir"
}

write_native_launcher() {
  local dir="$1"
  local launcher="$dir/.poster-run.sh"
  cat >"$launcher" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [[ -f "$SCRIPT_DIR/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$SCRIPT_DIR/.env"
  set +a
fi

export POSTER_HOST="${POSTER_HOST:-${POSTER_BIND_HOST:-127.0.0.1}}"
export POSTER_PORT="${POSTER_PORT:-${POSTER_BIND_PORT:-8095}}"
export POSTER_DB_PATH="${POSTER_DB_PATH:-$SCRIPT_DIR/data/poster.db}"
export TZ="${TZ:-Asia/Shanghai}"

# 兼容与 Docker 共用 .env 时的容器内路径 /data/apns_auth_key.p8
if [[ "${POSTER_APNS_KEY_PATH:-}" == "/data/apns_auth_key.p8" && -f "$SCRIPT_DIR/data/apns_auth_key.p8" ]]; then
  export POSTER_APNS_KEY_PATH="$SCRIPT_DIR/data/apns_auth_key.p8"
fi

mkdir -p "$(dirname "$POSTER_DB_PATH")"
exec "$SCRIPT_DIR/.venv/bin/python" -m poster
EOF
  chmod 755 "$launcher"
}

setup_systemd_unit() {
  local dir="$1"
  require_cmd systemctl
  local run_user
  run_user="$(stat -c '%U' "$dir/data" 2>/dev/null || id -un)"
  if [[ "$run_user" == "UNKNOWN" || -z "$run_user" ]]; then
    run_user="$(id -un)"
  fi
  local run_group
  run_group="$(id -gn "$run_user" 2>/dev/null || id -gn)"

  local tmp_unit="/tmp/${SYSTEMD_SERVICE_NAME}.service.$$"
  cat >"$tmp_unit" <<EOF
[Unit]
Description=Poster Self-Hosted Push Notification Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${run_user}
Group=${run_group}
WorkingDirectory=${dir}
ExecStart=${dir}/.poster-run.sh
Restart=always
RestartSec=3
NoNewPrivileges=true
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
  run_root mv "$tmp_unit" "$SYSTEMD_UNIT_FILE"
  run_root chmod 644 "$SYSTEMD_UNIT_FILE"
  run_root systemctl daemon-reload
  run_root systemctl enable "$SYSTEMD_SERVICE_NAME" >/dev/null 2>&1 || true
  ok "已配置 systemd 服务：$SYSTEMD_UNIT_FILE（运行用户：${run_user}）"
}

# ---------- 各模式运行时操作 ----------
runtime_start_or_rebuild() {
  local dir="$1" mode="$2"
  case "$mode" in
    docker)
      require_cmd docker
      detect_compose
      info "正在构建并启动 Poster 容器..."
      (cd "$dir" && "${COMPOSE_CMD[@]}" up -d --build --remove-orphans)
      ;;
    systemd|uv)
      setup_python_env "$dir" "$mode"
      write_native_launcher "$dir"
      setup_systemd_unit "$dir"
      info "正在启动/重启 systemd 服务 (${SYSTEMD_SERVICE_NAME})..."
      run_root systemctl restart "$SYSTEMD_SERVICE_NAME"
      ;;
    pm2)
      require_cmd pm2
      setup_python_env "$dir" "$mode"
      write_native_launcher "$dir"
      if pm2 describe "$PM2_APP_NAME" >/dev/null 2>&1; then
        info "正在重启 PM2 服务 (${PM2_APP_NAME})..."
        pm2 restart "$PM2_APP_NAME" --update-env
      else
        info "正在启动 PM2 服务 (${PM2_APP_NAME})..."
        pm2 start "$dir/.poster-run.sh" --name "$PM2_APP_NAME" --interpreter bash --cwd "$dir"
      fi
      pm2 save >/dev/null 2>&1 || true
      ;;
  esac
}

runtime_restart() {
  local dir="$1" mode="$2"
  case "$mode" in
    docker)
      require_cmd docker
      detect_compose
      (cd "$dir" && "${COMPOSE_CMD[@]}" up -d --force-recreate)
      ;;
    systemd|uv)
      require_cmd systemctl
      write_native_launcher "$dir"
      run_root systemctl restart "$SYSTEMD_SERVICE_NAME"
      ;;
    pm2)
      require_cmd pm2
      write_native_launcher "$dir"
      pm2 restart "$PM2_APP_NAME" --update-env
      ;;
  esac
}

runtime_stop_and_remove() {
  local dir="$1" mode="$2"
  case "$mode" in
    docker)
      if [[ -f "$dir/compose.yaml" ]] && command -v docker >/dev/null 2>&1; then
        detect_compose
        info "正在停止并移除容器与网络..."
        if [[ "$REMOVE_IMAGE" == "true" ]]; then
          (cd "$dir" && "${COMPOSE_CMD[@]}" down --remove-orphans --rmi local) || true
        else
          (cd "$dir" && "${COMPOSE_CMD[@]}" down --remove-orphans) || true
        fi
      fi
      ;;
    systemd|uv)
      if command -v systemctl >/dev/null 2>&1; then
        info "正在停止并注销 systemd 服务..."
        run_root systemctl disable --now "$SYSTEMD_SERVICE_NAME" >/dev/null 2>&1 || true
        if [[ -f "$SYSTEMD_UNIT_FILE" ]]; then
          run_root rm -f "$SYSTEMD_UNIT_FILE"
          run_root systemctl daemon-reload || true
        fi
      fi
      rm -f "$dir/.poster-run.sh"
      ;;
    pm2)
      if command -v pm2 >/dev/null 2>&1; then
        info "正在停止并删除 PM2 服务..."
        pm2 delete "$PM2_APP_NAME" >/dev/null 2>&1 || true
        pm2 save >/dev/null 2>&1 || true
      fi
      rm -f "$dir/.poster-run.sh"
      ;;
  esac
}

# ---------- 子命令实现 ----------
cmd_install() {
  require_cmd git
  local dir="$TARGET_DIR"
  local mode
  mode="$(choose_install_mode)"

  info "目标安装目录：$dir"
  info "已选部署方式：$(mode_label "$mode") [$mode]"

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

  setup_env_file "$dir" "$mode"
  fix_data_permissions "$dir" "$mode"
  runtime_start_or_rebuild "$dir" "$mode"
  wait_for_health "$dir" "$mode"
  install_ctl_symlink "$dir"

  local bind_host bind_port
  bind_host="$(read_env_val "$dir/.env" "POSTER_BIND_HOST" "127.0.0.1")"
  bind_port="$(read_env_val "$dir/.env" "POSTER_BIND_PORT" "8095")"
  echo ""
  ok "Poster 服务端安装完成！"
  printf "  - 部署方式：%s (%s)\n" "$(mode_label "$mode")" "$mode"
  printf "  - 安装目录：%s\n" "$dir"
  printf "  - 监听地址：http://%s:%s\n" "$bind_host" "$bind_port"
  printf "  - 配置文件：%s/.env（修改后执行 poster restart 生效）\n" "$dir"
  printf "  - 一键更新：poster update\n"
  printf "  - 一键卸载：poster uninstall\n"
}

cmd_update() {
  require_cmd git
  local dir="$TARGET_DIR"
  [[ -f "$dir/compose.yaml" && -d "$dir/.git" ]] || die "未在 $dir 找到已安装的 Poster Git 仓库，请用 --dir 指定安装目录或先执行 install。"

  local mode
  mode="$(detect_active_mode "$dir")"
  local before_sha after_sha
  before_sha="$(git -C "$dir" rev-parse --short HEAD)"
  info "当前版本：$before_sha | 部署方式：$(mode_label "$mode") [$mode]（目录：$dir）"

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
  fix_data_permissions "$dir" "$mode"
  runtime_start_or_rebuild "$dir" "$mode"

  if wait_for_health "$dir" "$mode"; then
    install_ctl_symlink "$dir"
    if [[ "$before_sha" == "$after_sha" ]]; then
      ok "Poster 已完成重建并健康运行（代码已是最新：$after_sha）。"
    else
      ok "Poster 已成功升级：${before_sha} -> ${after_sha}"
      git -C "$dir" log --oneline "${before_sha}..${after_sha}" | sed 's/^/  • /'
    fi
  else
    err "升级后健康检查失败！如需快速回滚，可执行："
    err "  cd $dir && git checkout $before_sha && poster restart"
    exit 1
  fi
}

cmd_uninstall() {
  local dir="$TARGET_DIR"
  [[ -d "$dir" ]] || die "安装目录不存在：$dir"
  local mode
  mode="$(detect_active_mode "$dir")"

  warn "即将卸载 Poster 服务端（目录：$dir | 部署方式：$mode）"
  if [[ "$PURGE_DATA" == "true" ]]; then
    warn "已指定 --purge：将同时永久删除 $dir/data 数据库/媒体、.env 与整个目录！"
  else
    info "默认保留 $dir/data 数据目录与 .env 配置（如需彻底清空请追加 --purge）。"
  fi

  if ! confirm_prompt "确认继续卸载 Poster 服务端？" false; then
    info "已取消卸载。"
    return 0
  fi

  runtime_stop_and_remove "$dir" "$mode"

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
    ok "Poster 服务已卸载，数据与配置仍安全保留在：$dir/data 与 $dir/.env"
  fi
}

cmd_status() {
  local dir="$TARGET_DIR"
  [[ -d "$dir" ]] || die "安装目录不存在：$dir"
  local mode
  mode="$(detect_active_mode "$dir")"
  printf "部署方式：%s (%s)\n" "$(mode_label "$mode")" "$mode"
  if [[ -d "$dir/.git" ]]; then
    printf "代码版本：%s (%s)\n" "$(git -C "$dir" rev-parse --short HEAD)" "$(git -C "$dir" log -1 --format=%s)"
  fi
  case "$mode" in
    docker)
      require_cmd docker
      detect_compose
      (cd "$dir" && "${COMPOSE_CMD[@]}" ps)
      ;;
    systemd|uv)
      require_cmd systemctl
      run_root systemctl status "$SYSTEMD_SERVICE_NAME" --no-pager -l || true
      ;;
    pm2)
      require_cmd pm2
      pm2 describe "$PM2_APP_NAME" || true
      ;;
  esac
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
  local dir="$TARGET_DIR"
  local mode
  mode="$(detect_active_mode "$dir")"
  case "$mode" in
    docker)
      require_cmd docker
      detect_compose
      (cd "$dir" && "${COMPOSE_CMD[@]}" logs -f --tail=100 poster)
      ;;
    systemd|uv)
      require_cmd journalctl
      run_root journalctl -u "$SYSTEMD_SERVICE_NAME" -f -n 100
      ;;
    pm2)
      require_cmd pm2
      pm2 logs "$PM2_APP_NAME" --lines 100
      ;;
  esac
}

cmd_restart() {
  local dir="$TARGET_DIR"
  local mode
  mode="$(detect_active_mode "$dir")"
  fix_data_permissions "$dir" "$mode"
  runtime_restart "$dir" "$mode"
  wait_for_health "$dir" "$mode"
}

cmd_backup() {
  local dir="$TARGET_DIR"
  [[ -d "$dir/data" ]] || die "未找到数据目录：$dir/data"
  FULL_BACKUP="true" backup_data "$dir"
}

show_help() {
  cat <<'EOF'
Poster 服务端一键部署 / 更新 / 卸载脚本（支持 Docker / systemd / uv / PM2）

用法：
  poster <命令> [选项]     （或 ./deploy.sh <命令> [选项]）

命令：
  install     一键部署安装（交互选择或通过 --mode 指定部署方式）
  update      自动备份数据库、拉取最新代码、按当前模式重启并校验健康检查
  uninstall   停止并移除服务（默认保留 ./data 与 .env，加 --purge 彻底清除）
  status      查看部署模式、代码版本、运行状态与 /health 探针
  logs        查看服务端实时日志
  restart     重启服务端并验证健康检查
  backup      手动执行 SQLite 热备与媒体目录归档
  help        显示本帮助信息

通用选项：
  --domain <域名>        指定服务端访问域名（唯一推荐配置项，如 poster.example.com）
  -m, --mode <模式>      指定部署方式：docker | systemd | uv | pm2
  -d, --dir <路径>       指定安装目录（默认自动识别当前目录，否则 /opt/poster）
  -b, --branch <分支>    指定 Git 分支（默认 main）
  --repo <URL>           指定 Git 仓库地址（默认 https://github.com/Level6me/poster.git）
  -y, --yes              非交互模式，跳过确认并采用默认值
  --force                update 时强制同步至远端分支（丢弃本地代码修改，保留 data/.env）
  --no-backup            update 时跳过自动数据库备份
  --purge                uninstall 时彻底删除数据目录、.env 与安装目录
  --keep-image           docker 模式 uninstall 时保留本地构建的 Docker 镜像

示例：
  # 极简一行安装（仅需填入你的域名，其余全自动配置）
  curl -fsSL https://raw.githubusercontent.com/Level6me/poster/main/deploy.sh | bash -s -- install --domain poster.example.com

  # 直接指定无 Docker 的 systemd 裸机部署
  ./deploy.sh install --mode systemd --domain poster.example.com

  # 使用 uv 自动拉取 Python 3.13 + systemd 部署
  ./deploy.sh install --mode uv -y

  # 使用 PM2 进程托管部署
  ./deploy.sh install --mode pm2 -y

  # 全自动无交互更新（自动识别当前部署方式）
  poster update -y
EOF
}

interactive_menu() {
  local cur_mode
  cur_mode="$(detect_active_mode "$TARGET_DIR")"
  printf "\n%b========== Poster 服务端一键运维面板 ==========%b\n" "$C_BOLD" "$C_RESET"
  printf "  当前目标目录：%s\n" "$TARGET_DIR"
  printf "  当前部署模式：%s (%s)\n\n" "$(mode_label "$cur_mode")" "$cur_mode"
  echo "  1) 一键部署安装 (install，可选 Docker/systemd/uv/PM2)"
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
DEPLOY_MODE="${POSTER_DEPLOY_MODE:-}"
SERVER_DOMAIN="${POSTER_DOMAIN:-}"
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
    --domain)
      [[ $# -ge 2 ]] || die "--domain 需要提供服务端域名（例如 poster.example.com）"
      SERVER_DOMAIN="$2"
      shift 2
      ;;
    -m|--mode)
      [[ $# -ge 2 ]] || die "--mode 需要提供模式名（docker | systemd | uv | pm2）"
      DEPLOY_MODE="$2"
      validate_mode "$DEPLOY_MODE"
      shift 2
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
      die "未知参数：$1（执行 poster --help 查看帮助）"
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
