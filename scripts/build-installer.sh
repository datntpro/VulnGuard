#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
# VulnGuard — build a single self-extracting Linux installer.
#
# Packages the source needed by install/install.sh (the native,
# no-Docker installer) into ONE runnable file:
#   vulnguard-installer-<version>.run
#       shell self-extract header + gzipped tar payload (makeself-style,
#       no extra dependency — pure `awk`/`tail`/`tar`).
#       `sudo ./vulnguard-installer-<version>.run` extracts to /opt/vulnguard
#       then runs install/install.sh (venv + scanner tools + systemd).
# plus a fallback plain tarball:
#   vulnguard-<version>.tar.gz   (+ README one-liner inside)
# plus sha256 checksums for both.
#
# Usage:
#   scripts/build-installer.sh            # build into dist/
#   VERSION=1.2.3 scripts/build-installer.sh
#   OUTDIR=/tmp/out scripts/build-installer.sh
# ─────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

OUTDIR="${OUTDIR:-$REPO_ROOT/dist}"

# Default install prefix baked into the .run (project ends up at $PREFIX/vulnguard).
DEFAULT_PREFIX="${DEFAULT_PREFIX:-/opt}"

info() { echo "▶ $*" >&2; }

# ── 1. Resolve version (env → api/main.py → git tag → fallback) ──
resolve_version() {
    if [ -n "${VERSION:-}" ]; then echo "$VERSION"; return; fi
    local v
    v="$(grep -m1 -oE 'version="[0-9][^"]*"' "$REPO_ROOT/api/main.py" 2>/dev/null \
            | head -1 | sed -E 's/version="([^"]*)"/\1/')"
    if [ -n "$v" ]; then echo "$v"; return; fi
    v="$(git -C "$REPO_ROOT" describe --tags --abbrev=0 2>/dev/null | sed 's/^v//')"
    if [ -n "$v" ]; then echo "$v"; return; fi
    echo "0.0.0-dev"
}
VERSION="$(resolve_version)"
info "Version: $VERSION"

# ── 2. Stage the source (tracked files only, minus heavy/unneeded dirs) ──
# Everything the native installer + the running app need; drop test/eval/docs
# and CI/compose cruft that are not used by install/install.sh at runtime.
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/vg-installer.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
PKGDIR="$STAGE/vulnguard"
mkdir -p "$PKGDIR"

info "Staging source via git archive..."
git -C "$REPO_ROOT" archive --format=tar HEAD | tar -x -C "$PKGDIR"

# Prune what the native install does not need (keeps the payload small).
PRUNE=(tests eval docs .github .gitleaks.toml
       docker-compose.yml docker-compose.lan.yml docker-compose.local-images.yml
       docker-compose.pentest-sandbox.yml .dockerignore
       File-Assistant-Specification.docx File-Assistant-Implementation-Plan.md
       FILE-ASSISTANT-IMPLEMENTATION-COMPLETE.md FILE-ASSISTANT-QUICKSTART.md
       requirements-dev.txt requirements-dev.in run.ps1 setup.ps1)
for p in "${PRUNE[@]}"; do rm -rf "${PKGDIR:?}/$p"; done

# Record the version inside the package for traceability.
echo "$VERSION" > "$PKGDIR/VERSION"

# One-line install README for the plain-tarball fallback path.
cat > "$PKGDIR/INSTALL.txt" <<EOF
VulnGuard $VERSION — native Linux install (no Docker)
Extract, then:  sudo bash vulnguard/install/install.sh
Web UI: http://localhost:8080  ·  Service: systemctl status vulnguard
EOF

mkdir -p "$OUTDIR"

# ── 3. Build the gzipped tar payload ──
PAYLOAD="$STAGE/payload.tar.gz"
info "Building payload tarball..."
tar -C "$STAGE" --owner=0 --group=0 -czf "$PAYLOAD" vulnguard

# Fallback plain tarball (same payload, named for release).
TARBALL="$OUTDIR/vulnguard-$VERSION.tar.gz"
cp "$PAYLOAD" "$TARBALL"

# ── 4. Assemble the self-extracting .run (header + payload) ──
RUN="$OUTDIR/vulnguard-installer-$VERSION.run"
HEADER="$STAGE/header.sh"

# Header is self-locating: it finds the payload boundary by the marker line
# (anchored ^...$, so the awk pattern line itself never matches) and pipes the
# tail to tar. No hardcoded line offset, no external dependency.
sed -e "s|@@VERSION@@|$VERSION|g" \
    -e "s|@@PREFIX@@|$DEFAULT_PREFIX|g" \
    > "$HEADER" <<'VGHEADER'
#!/usr/bin/env bash
# VulnGuard self-extracting installer — @@VERSION@@
set -euo pipefail

VG_VERSION="@@VERSION@@"
VG_DEFAULT_PREFIX="@@PREFIX@@"
MARKER="__VULNGUARD_PAYLOAD_BELOW__"
SELF="$0"

usage() {
    cat <<USAGE
VulnGuard self-extracting installer (v$VG_VERSION)

Usage: sudo ./$(basename "$SELF") [options]

  (no option)     Extract to PREFIX/vulnguard and run the native installer
                  (needs root: installs venv + scanner tools + systemd service).
  --prefix DIR    Parent dir to extract into (default: $VG_DEFAULT_PREFIX
                  → project at DIR/vulnguard).
  --no-install    Extract only; do not run install/install.sh.
  --list          List payload contents and exit (no root needed).
  --check         Extract to a temp dir and verify the payload, then exit
                  (no root, no system changes).
  --help          Show this help.
USAGE
}

payload_start() {
    awk -v m="^$MARKER\$" '$0 ~ m { print NR + 1; exit }' "$SELF"
}

emit_payload() {
    local start; start="$(payload_start)"
    if [ -z "$start" ]; then echo "✗ payload marker not found — file truncated?" >&2; exit 1; fi
    tail -n +"$start" "$SELF"
}

do_list()  { emit_payload | tar -tzf - ; }

VG_TMP=""
cleanup_tmp() { [ -n "${VG_TMP:-}" ] && rm -rf "$VG_TMP"; return 0; }
trap cleanup_tmp EXIT

do_check() {
    VG_TMP="$(mktemp -d)"
    emit_payload | tar -xzf - -C "$VG_TMP"
    local proj="$VG_TMP/vulnguard"
    [ -f "$proj/install/install.sh" ] || { echo "✗ install/install.sh missing in payload" >&2; exit 1; }
    [ -f "$proj/api/requirements.txt" ] || { echo "✗ api/requirements.txt missing in payload" >&2; exit 1; }
    [ -f "$proj/.env.native.example" ] || { echo "✗ .env.native.example missing in payload" >&2; exit 1; }
    bash -n "$proj/install/install.sh" || { echo "✗ install/install.sh has a syntax error" >&2; exit 1; }
    local n; n="$(emit_payload | tar -tzf - | wc -l)"
    echo "✓ payload OK — $n entries, install/install.sh present and syntactically valid (v$VG_VERSION)"
}

PREFIX="$VG_DEFAULT_PREFIX"
RUN_INSTALL=1
while [ $# -gt 0 ]; do
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --list) do_list; exit 0 ;;
        --check) do_check; exit 0 ;;
        --no-install) RUN_INSTALL=0; shift ;;
        --prefix) PREFIX="${2:?--prefix needs a directory}"; shift 2 ;;
        --prefix=*) PREFIX="${1#*=}"; shift ;;
        *) echo "✗ unknown option: $1" >&2; usage; exit 2 ;;
    esac
done

if [ "$RUN_INSTALL" -eq 1 ] && [ "$(id -u)" -ne 0 ]; then
    echo "✗ Cần quyền root để cài. Chạy lại: sudo ./$(basename "$SELF")" >&2
    echo "  (hoặc dùng --no-install để chỉ giải nén, --check để kiểm tra file.)" >&2
    exit 1
fi

mkdir -p "$PREFIX"
echo "▶ Giải nén VulnGuard $VG_VERSION vào $PREFIX/vulnguard ..."
emit_payload | tar -xzf - -C "$PREFIX"
PROJECT_DIR="$PREFIX/vulnguard"
echo "✓ Đã giải nén: $PROJECT_DIR"

if [ "$RUN_INSTALL" -eq 1 ]; then
    echo "▶ Chạy trình cài native (install/install.sh)..."
    bash "$PROJECT_DIR/install/install.sh"
else
    echo "▶ Đã giải nén xong (--no-install). Cài thủ công:"
    echo "    sudo bash $PROJECT_DIR/install/install.sh"
fi
exit 0
__VULNGUARD_PAYLOAD_BELOW__
VGHEADER

cat "$HEADER" "$PAYLOAD" > "$RUN"
chmod +x "$RUN"

# ── 5. Checksums ──
( cd "$OUTDIR" && sha256sum "$(basename "$RUN")" > "$(basename "$RUN").sha256" )
( cd "$OUTDIR" && sha256sum "$(basename "$TARBALL")" > "$(basename "$TARBALL").sha256" )

info "Done."
echo "$RUN"
echo "$TARBALL"
echo "$RUN.sha256"
echo "$TARBALL.sha256"
