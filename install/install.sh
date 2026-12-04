#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
# VulnGuard — Native Install Script (KHÔNG cần Docker)
# Mục tiêu: chạy được trên Oracle Linux (8/9, dnf/RHEL family)
# (máy nội bộ bị hạn chế quyền, policy công ty, không cài Docker được)
# Vẫn hỗ trợ Debian/Ubuntu (apt) nếu cần dùng lại trên môi trường khác.
#
# Cài: Python venv + FastAPI app + scanner tools (Semgrep, Bandit,
# Trivy, pip-audit, Checkov, Hadolint, Grype, Gitleaks, detect-secrets)
# trực tiếp trên host, đăng ký systemd service để tự chạy.
#
# Usage:
#   sudo bash install/install.sh
# ─────────────────────────────────────────────────────────────
set -euo pipefail

# ── Màu output ──────────────────────────────────────────────
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
log()  { echo -e "${GREEN}▶${NC} $1"; }
warn() { echo -e "${YELLOW}⚠${NC} $1"; }
err()  { echo -e "${RED}✗${NC} $1"; }

# ── Phải chạy bằng root (cần apt-get, systemd, /etc) ──────────
if [ "$(id -u)" -ne 0 ]; then
    err "Script này cần chạy với quyền root."
    echo "  → Chạy lại: sudo bash install/install.sh"
    exit 1
fi

# ── Xác định project dir (parent của install/) ────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
log "Project dir: $PROJECT_DIR"

# ── User thực sự sở hữu project (không chạy service bằng root) ─
SERVICE_USER="${SUDO_USER:-$(logname 2>/dev/null || echo root)}"
SERVICE_GROUP="$(id -gn "$SERVICE_USER" 2>/dev/null || echo "$SERVICE_USER")"
log "Service sẽ chạy với user: $SERVICE_USER"

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
    x86_64|amd64) ARCH="amd64"; ARCH_X="x86_64" ;;
    aarch64|arm64) ARCH="arm64"; ARCH_X="arm64" ;;
    *) err "Kiến trúc không hỗ trợ: $ARCH_RAW"; exit 1 ;;
esac
log "Kiến trúc: $ARCH_RAW ($ARCH)"

# ── Phát hiện distro + package manager (Oracle Linux/RHEL = dnf, Debian/Ubuntu = apt) ──
DISTRO_ID="unknown"
DISTRO_VERSION_ID=""
if [ -f /etc/os-release ]; then
    . /etc/os-release
    DISTRO_ID="${ID:-unknown}"
    DISTRO_VERSION_ID="${VERSION_ID:-}"
fi

if command -v dnf >/dev/null 2>&1; then
    PKG_MGR="dnf"
elif command -v yum >/dev/null 2>&1; then
    PKG_MGR="yum"
elif command -v apt-get >/dev/null 2>&1; then
    PKG_MGR="apt"
else
    err "Không tìm thấy dnf/yum/apt-get — distro không được hỗ trợ."
    exit 1
fi
log "Distro: $DISTRO_ID $DISTRO_VERSION_ID — package manager: $PKG_MGR"

# ─────────────────────────────────────────────────────────────
# 1. System dependencies
# ─────────────────────────────────────────────────────────────
log "Cài system dependencies ($PKG_MGR)..."
if [ "$PKG_MGR" = "dnf" ] || [ "$PKG_MGR" = "yum" ]; then
    # Oracle Linux/RHEL: python3-venv không tồn tại riêng, nằm trong python3
    # (module venv built-in). EPEL không cần cho các package này.
    "$PKG_MGR" install -y -q \
        python3 python3-pip \
        curl wget git unzip tar ca-certificates gnupg2 \
        firewalld policycoreutils-python-utils >/dev/null 2>&1 \
        || "$PKG_MGR" install -y -q \
            python3 python3-pip \
            curl wget git unzip tar ca-certificates gnupg2 >/dev/null
else
    apt-get update -qq
    apt-get install -y --no-install-recommends \
        python3 python3-venv python3-pip \
        curl wget git unzip ca-certificates gnupg apt-transport-https >/dev/null
fi

PY_VERSION="$(python3 --version 2>&1 | awk '{print $2}')"
log "Python: $PY_VERSION"

# ─────────────────────────────────────────────────────────────
# 2. Scanner tools — binaries (giống Dockerfile, nhưng cài trực tiếp host)
# ─────────────────────────────────────────────────────────────

# 2.1 Trivy — qua repo chính thức (rpm cho Oracle Linux/RHEL, deb cho Debian/Ubuntu)
if ! command -v trivy >/dev/null 2>&1; then
    log "Cài Trivy..."
    if [ "$PKG_MGR" = "dnf" ] || [ "$PKG_MGR" = "yum" ]; then
        RELEASEVER="$(rpm -E %{rhel} 2>/dev/null || echo 9)"
        cat > /etc/yum.repos.d/trivy.repo <<EOF
[trivy]
name=Trivy repository
baseurl=https://aquasecurity.github.io/trivy-repo/rpm/releases/${RELEASEVER}/\$basearch/
gpgcheck=true
enabled=true
gpgkey=https://aquasecurity.github.io/trivy-repo/rpm/public.key
EOF
        "$PKG_MGR" install -y -q trivy >/dev/null \
            || warn "Trivy install qua repo thất bại — kiểm tra lại $RELEASEVER có đúng version Oracle Linux không."
    else
        wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key \
            | gpg --dearmor > /usr/share/keyrings/trivy.gpg
        echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
            > /etc/apt/sources.list.d/trivy.list
        apt-get update -qq
        apt-get install -y trivy >/dev/null
    fi
else
    log "Trivy đã có — bỏ qua ($(trivy --version | head -1))"
fi

# Mọi binary tải về đều pin phiên bản + sha256 theo kiến trúc (cùng giá trị với api/Dockerfile).
# Đổi phiên bản: cập nhật cả hai nơi, lấy sha256 từ file checksums của release.
DL_DIR="$(mktemp -d)"
trap 'rm -rf "$DL_DIR"' EXIT

# fetch_verified URL SHA256 FILE — trả lỗi (và xoá file) nếu tải hỏng hoặc sai checksum.
fetch_verified() {
    if curl -fsSL "$1" -o "$3" && echo "$2  $3" | sha256sum -c - >/dev/null; then
        return 0
    fi
    rm -f "$3"
    return 1
}

# 2.2 Gitleaks — binary release (tool lõi: tải/kiểm lỗi → dừng cài)
if ! command -v gitleaks >/dev/null 2>&1; then
    log "Cài Gitleaks..."
    GL_ARCH="x64"; [ "$ARCH" = "arm64" ] && GL_ARCH="arm64"
    SUM="ba6dbb656933921c775ee5a2d1c13a91046e7952e9d919f9bac4cec61d628e7d"
    [ "$ARCH" = "arm64" ] && SUM="bf5f7f466ebfade1296c8bd32cf7d3f592c2aa78836aa9980ffbe2cadca7a861"
    fetch_verified "https://github.com/gitleaks/gitleaks/releases/download/v8.18.4/gitleaks_8.18.4_linux_${GL_ARCH}.tar.gz" \
        "$SUM" "$DL_DIR/gitleaks.tgz" \
        || { err "Gitleaks: tải hoặc kiểm sha256 thất bại — dừng cài."; exit 1; }
    tar -xzf "$DL_DIR/gitleaks.tgz" -C "$DL_DIR" gitleaks
    install -m 0755 "$DL_DIR/gitleaks" /usr/local/bin/gitleaks
else
    log "Gitleaks đã có — bỏ qua"
fi

# 2.3 Hadolint — binary release (tool lõi)
if ! command -v hadolint >/dev/null 2>&1; then
    log "Cài Hadolint..."
    HL_ARCH="x86_64"; [ "$ARCH" = "arm64" ] && HL_ARCH="arm64"
    SUM="56de6d5e5ec427e17b74fa48d51271c7fc0d61244bf5c90e828aab8362d55010"
    [ "$ARCH" = "arm64" ] && SUM="5798551bf19f33951881f15eb238f90aef023f11e7ec7e9f4c37961cb87c5df6"
    fetch_verified "https://github.com/hadolint/hadolint/releases/download/v2.12.0/hadolint-Linux-${HL_ARCH}" \
        "$SUM" "$DL_DIR/hadolint" \
        || { err "Hadolint: tải hoặc kiểm sha256 thất bại — dừng cài."; exit 1; }
    install -m 0755 "$DL_DIR/hadolint" /usr/local/bin/hadolint
else
    log "Hadolint đã có — bỏ qua"
fi

# 2.4 Grype — release tarball (tuỳ chọn)
if ! command -v grype >/dev/null 2>&1; then
    log "Cài Grype..."
    GRYPE_VERSION="0.122.1"
    SUM="f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538"
    [ "$ARCH" = "arm64" ] && SUM="819e5be3d9516432fedb7b6b56df7306c3a16607606dfc05826eefbb00e471da"
    fetch_verified "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_${ARCH}.tar.gz" \
        "$SUM" "$DL_DIR/grype.tgz" \
    && tar -xzf "$DL_DIR/grype.tgz" -C "$DL_DIR" grype \
    && install -m 0755 "$DL_DIR/grype" /usr/local/bin/grype \
    || warn "Grype install thất bại — bỏ qua (không bắt buộc, chỉ ảnh hưởng CONTAINER scan)"
else
    log "Grype đã có — bỏ qua"
fi

# 2.5 Katana — web crawler dùng để build sitemap/endpoint inventory cho domain
#     (feature "Domain Sitemap / WAF Baseline")
if ! command -v katana >/dev/null 2>&1; then
    log "Cài Katana..."
    KT_VERSION="1.5.0"
    SUM="592890e5febaf5706d0a962d96299512418d6eccce6388cf1600e1f078ed359d"
    [ "$ARCH" = "arm64" ] && SUM="ca03709887bbf23b2110d48bbf8aeacc5cb0915c8dda0f035dc79a53bcfd68e4"
    fetch_verified "https://github.com/projectdiscovery/katana/releases/download/v${KT_VERSION}/katana_${KT_VERSION}_linux_${ARCH}.zip" \
        "$SUM" "$DL_DIR/katana.zip" \
    && unzip -p "$DL_DIR/katana.zip" katana > "$DL_DIR/katana" \
    && install -m 0755 "$DL_DIR/katana" /usr/local/bin/katana \
    || warn "Katana install thất bại — bỏ qua (chỉ ảnh hưởng tính năng Domain Sitemap)"
else
    log "Katana đã có — bỏ qua"
fi

# 2.6 Nuclei — web vulnerability scanner (feature "Web Scan"), quét URL Katana đã crawl
if ! command -v nuclei >/dev/null 2>&1; then
    log "Cài Nuclei..."
    NU_VERSION="3.4.7"
    SUM="1eb0c78ab15c1a271ae4cc86c5d08cb386cda89e69ecb0cd1a4356da8abdf0dd"
    [ "$ARCH" = "arm64" ] && SUM="5b46e7bde6b79a5bf0697d002139630e9f7f34dcb3ab95fc7cb980983d9cdb89"
    fetch_verified "https://github.com/projectdiscovery/nuclei/releases/download/v${NU_VERSION}/nuclei_${NU_VERSION}_linux_${ARCH}.zip" \
        "$SUM" "$DL_DIR/nuclei.zip" \
    && unzip -p "$DL_DIR/nuclei.zip" nuclei > "$DL_DIR/nuclei" \
    && install -m 0755 "$DL_DIR/nuclei" /usr/local/bin/nuclei \
    || warn "Nuclei install thất bại — bỏ qua (chỉ ảnh hưởng tính năng Web Scan)"
else
    log "Nuclei đã có — bỏ qua"
fi

# 2.7 nmap — port/service scan cho Pentest Agent (cài qua package manager của distro)
if ! command -v nmap >/dev/null 2>&1; then
    log "Cài nmap..."
    if command -v apt-get >/dev/null 2>&1; then sudo apt-get install -y nmap || warn "nmap install thất bại";
    elif command -v dnf >/dev/null 2>&1; then sudo dnf install -y nmap || warn "nmap install thất bại";
    elif command -v yum >/dev/null 2>&1; then sudo yum install -y nmap || warn "nmap install thất bại";
    else warn "Không rõ package manager — cài nmap thủ công cho Pentest Agent"; fi
else
    log "nmap đã có — bỏ qua"
fi

# 2.8 sqlmap — kiểm thử SQLi cho Pentest Agent (DESTRUCTIVE, luôn qua approval)
if ! command -v sqlmap >/dev/null 2>&1; then
    log "Cài sqlmap..."
    if command -v apt-get >/dev/null 2>&1; then sudo apt-get install -y sqlmap || warn "sqlmap install thất bại";
    elif command -v dnf >/dev/null 2>&1; then sudo dnf install -y sqlmap || warn "sqlmap install thất bại";
    else
        # Không có apt/dnf: bản PyPI pin theo hash, trong venv riêng.
        python3 -m venv "$PROJECT_DIR/venv-tools/sqlmap" \
        && "$PROJECT_DIR/venv-tools/sqlmap/bin/pip" install --no-cache-dir -q --require-hashes \
            -r "$PROJECT_DIR/scripts/tool-requirements-sqlmap.txt" \
        && ln -sf "$PROJECT_DIR/venv-tools/sqlmap/bin/sqlmap" /usr/local/bin/sqlmap \
        || warn "Cài sqlmap thủ công cho Pentest Agent"
    fi
else
    log "sqlmap đã có — bỏ qua"
fi

# ─────────────────────────────────────────────────────────────
# 3. Python virtualenv + dependencies
# ─────────────────────────────────────────────────────────────
log "Tạo Python virtualenv tại $PROJECT_DIR/venv..."
python3 -m venv "$PROJECT_DIR/venv"
VENV_PIP="$PROJECT_DIR/venv/bin/pip"

log "Cài API dependencies (lockfile có hash; gồm detect-secrets)..."
"$VENV_PIP" install --no-cache-dir --require-hashes -r "$PROJECT_DIR/api/requirements.txt" -q

# Scanner CLI (Semgrep, Bandit, Checkov, pip-audit): mỗi tool một venv riêng từ lockfile
# docker/scanners/<tool>.txt, KHÔNG cài chung vào venv của app (xung đột opentelemetry → semgrep
# im lặng 0 finding, N-4). Symlink vào venv/bin để run.sh/systemd (PATH) tìm thấy.
log "Cài scanner Python (venv riêng từng tool)..."
for tool in semgrep bandit checkov pip-audit; do
    python3 -m venv "$PROJECT_DIR/venv-tools/$tool"
    "$PROJECT_DIR/venv-tools/$tool/bin/pip" install --no-cache-dir -q --require-hashes \
        -r "$PROJECT_DIR/docker/scanners/$tool.txt"
    ln -sf "$PROJECT_DIR/venv-tools/$tool/bin/$tool" "$PROJECT_DIR/venv/bin/$tool"
done

# nuclei-templates bản pin + sha256 (nguồn pin duy nhất: scripts/setup.py), cài bằng chính user chạy
# service vào ~/nuclei-templates của user đó. Web scan chạy với -duc nên không tự tải lúc chạy.
if command -v nuclei >/dev/null 2>&1; then
    log "Cài nuclei-templates (bản pin)..."
    SERVICE_HOME="$(getent passwd "$SERVICE_USER" | cut -d: -f6)"
    runuser -u "$SERVICE_USER" -- env HOME="$SERVICE_HOME" \
        "$PROJECT_DIR/venv/bin/python" "$PROJECT_DIR/scripts/setup.py" --nuclei-templates \
        || warn "Không cài được nuclei-templates — Web Scan cần template (xem docs/wiki/Installation.md)"
fi

# Pre-cache Semgrep rules (tránh tải lại mỗi lần scan)
log "Pre-cache Semgrep rules..."
export SEMGREP_HOME="$PROJECT_DIR/.semgrep"
"$PROJECT_DIR/venv/bin/semgrep" \
    --config p/python --config p/security-audit --config p/owasp-top-ten \
    --metrics=off --dry-run /dev/null >/dev/null 2>&1 || true

# ─────────────────────────────────────────────────────────────
# 4. Storage + .env
# ─────────────────────────────────────────────────────────────
log "Tạo thư mục storage..."
mkdir -p "$PROJECT_DIR/storage/db" "$PROJECT_DIR/storage/reports"

if [ ! -f "$PROJECT_DIR/.env" ]; then
    log "Tạo .env từ .env.native.example..."
    cp "$PROJECT_DIR/.env.native.example" "$PROJECT_DIR/.env"
    # Set absolute path đúng theo project dir thật
    sed -i "s#sqlite:////opt/vulnguard/storage/db/vulnguard.db#sqlite:///${PROJECT_DIR}/storage/db/vulnguard.db#" "$PROJECT_DIR/.env"
    sed -i "s#/opt/vulnguard/storage/scanner_config.json#${PROJECT_DIR}/storage/scanner_config.json#" "$PROJECT_DIR/.env"
    warn "Nhớ mở .env và sửa SCAN_WORKSPACE trỏ đúng thư mục chứa source code cần scan."
else
    log ".env đã tồn tại — không ghi đè."
fi

chown -R "$SERVICE_USER:$SERVICE_GROUP" "$PROJECT_DIR/storage" "$PROJECT_DIR/venv" "$PROJECT_DIR/.env" 2>/dev/null || true

# ─────────────────────────────────────────────────────────────
# 5. systemd service
# ─────────────────────────────────────────────────────────────
VULNGUARD_PORT="$(grep -m1 '^VULNGUARD_PORT=' "$PROJECT_DIR/.env" 2>/dev/null | cut -d= -f2 || echo 8080)"
VULNGUARD_PORT="${VULNGUARD_PORT:-8080}"

log "Tạo systemd service (port $VULNGUARD_PORT)..."
sed \
    -e "s#__PROJECT_DIR__#${PROJECT_DIR}#g" \
    -e "s#__SERVICE_USER__#${SERVICE_USER}#g" \
    -e "s#__SERVICE_GROUP__#${SERVICE_GROUP}#g" \
    -e "s#__VULNGUARD_PORT__#${VULNGUARD_PORT}#g" \
    "$SCRIPT_DIR/vulnguard.service.template" > /etc/systemd/system/vulnguard.service

systemctl daemon-reload
systemctl enable vulnguard.service >/dev/null
systemctl restart vulnguard.service

sleep 2
if systemctl is-active --quiet vulnguard.service; then
    log "VulnGuard đang chạy! ✅"
else
    err "Service không start được — xem log: journalctl -u vulnguard -n 50"
    exit 1
fi

# ─────────────────────────────────────────────────────────────
# 5b. firewalld — Oracle Linux mặc định bật firewalld, cần mở port
# ─────────────────────────────────────────────────────────────
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
    log "Mở port $VULNGUARD_PORT/tcp trên firewalld..."
    firewall-cmd --permanent --add-port="${VULNGUARD_PORT}/tcp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
else
    warn "firewalld không chạy — nếu có firewall khác, tự mở port $VULNGUARD_PORT/tcp."
fi

# ─────────────────────────────────────────────────────────────
# 5c. SELinux — Oracle Linux thường enforcing, có thể chặn venv binary
# ─────────────────────────────────────────────────────────────
if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" = "Enforcing" ]; then
    warn "SELinux đang Enforcing. Nếu service không start hoặc lỗi quyền truy cập file,"
    warn "  kiểm tra: ausearch -m avc -ts recent | audit2why"
    warn "  hoặc gắn lại context cho thư mục project: restorecon -Rv \"$PROJECT_DIR\""
    restorecon -Rv "$PROJECT_DIR" >/dev/null 2>&1 || true
fi

# ─────────────────────────────────────────────────────────────
# 6. Tóm tắt
# ─────────────────────────────────────────────────────────────
echo ""
echo "─────────────────────────────────────────────"
echo " ✅ VulnGuard đã cài xong (native, không Docker)"
echo "─────────────────────────────────────────────"
echo "  Web UI    : http://localhost:${VULNGUARD_PORT}"
echo "  API docs  : http://localhost:${VULNGUARD_PORT}/docs"
echo "  .env      : $PROJECT_DIR/.env"
echo "  Logs      : journalctl -u vulnguard -f"
echo "  Service   : systemctl {status|restart|stop} vulnguard"
echo ""
echo "  ⚠ Nhớ sửa SCAN_WORKSPACE trong .env, rồi:"
echo "    systemctl restart vulnguard"
echo ""
echo "  AI Analysis cần Ollama chạy trên host:"
echo "    Tải Ollama tại https://ollama.com/download"
echo "    ollama pull llama3.2"
echo ""
echo "  Tính năng Co-work (AI sửa code) cần coworker_host chạy riêng:"
echo "    bash $PROJECT_DIR/coworker_host/run.sh"
echo "    (xem install/coworker_host.service.template để chạy như systemd service)"
echo "─────────────────────────────────────────────"
