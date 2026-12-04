#!/usr/bin/env python3
"""
VulnGuard — trình cài đặt & chạy ĐA NỀN TẢNG (macOS · Linux · Windows).
Chỉ dùng thư viện chuẩn. Gọi qua setup.sh (mac/linux) hoặc setup.ps1 (windows),
hoặc trực tiếp:  python3 scripts/setup.py

  python3 scripts/setup.py                      # tương tác: chọn Docker/Native + công cụ
  python3 scripts/setup.py --tools sast,sca,web --no-run
  python3 scripts/setup.py --check              # kiểm tra công cụ đã cài
  python3 scripts/setup.py --nuclei-templates   # chỉ cài/làm mới nuclei-templates đã pin
  python3 scripts/setup.py --docker             # dùng Docker Compose (mọi OS)
"""
import argparse
import hashlib
import hmac
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.chdir(ROOT)

IS_WIN = platform.system() == "Windows"
IS_MAC = platform.system() == "Darwin"
OSKEY = {"Linux": "linux", "Darwin": "darwin", "Windows": "windows"}.get(platform.system(), platform.system().lower())
m = platform.machine().lower()
# Kiến trúc lạ giữ nguyên tên → không khớp bản pin nào → không tải gì.
ARCH = "arm64" if m in ("arm64", "aarch64") else ("amd64" if m in ("amd64", "x86_64") else m)
EXE = ".exe" if IS_WIN else ""

# ── màu (tắt trên Windows cổ) ──
def _c(code, s):
    if IS_WIN and not os.environ.get("WT_SESSION"):
        return s
    return f"\033[{code}m{s}\033[0m"
def g(s): print(_c("32", s))
def y(s): print(_c("33", s))
def r(s): print(_c("31", s))
def hr(): print("─" * 60)

# ── Bản tải đã pin ────────────────────────────────────────────
# Mọi file script này tự tải đều pin phiên bản + sha256 lấy từ file checksum CHÍNH THỨC của
# nhà phát hành (không bao giờ tính từ file vừa tải). Giá trị Linux trùng ARG trong api/Dockerfile.
# Đổi phiên bản: cập nhật bảng này cùng api/Dockerfile và trình cài trong install/.
_TRIVY = "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_"
_GRYPE = "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_"
_KATANA = "https://github.com/projectdiscovery/katana/releases/download/v1.5.0/katana_1.5.0_"
_NUCLEI = "https://github.com/projectdiscovery/nuclei/releases/download/v3.4.7/nuclei_3.4.7_"
_FFUF = "https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_"
_SONAR_V = "6.2.1.4610"
_SONAR = f"https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-{_SONAR_V}-"

_PINNED = {  # (tool, os, arch): (url, sha256)
    # sha256: https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_checksums.txt
    ("trivy", "linux", "amd64"): (_TRIVY + "Linux-64bit.tar.gz", "bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf"),
    ("trivy", "linux", "arm64"): (_TRIVY + "Linux-ARM64.tar.gz", "ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3"),
    ("trivy", "darwin", "amd64"): (_TRIVY + "macOS-64bit.tar.gz", "e08bb9ea449ecf66c6bfb03cbb8697c503ff33d35fc585c9747e3eaeb7ed4c7b"),
    ("trivy", "darwin", "arm64"): (_TRIVY + "macOS-ARM64.tar.gz", "ae7ea358326960406b703c77b2ac490190797d80b306b5b50c2a27221da0a5b8"),
    ("trivy", "windows", "amd64"): (_TRIVY + "windows-64bit.zip", "691f737a7e5566a673c3a74dab9160552ec32101e953b659e5c77443d16dddb6"),
    # sha256: https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_checksums.txt
    ("grype", "linux", "amd64"): (_GRYPE + "linux_amd64.tar.gz", "f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538"),
    ("grype", "linux", "arm64"): (_GRYPE + "linux_arm64.tar.gz", "819e5be3d9516432fedb7b6b56df7306c3a16607606dfc05826eefbb00e471da"),
    ("grype", "darwin", "amd64"): (_GRYPE + "darwin_amd64.tar.gz", "8063aef11b52e6da342068aa6980e92f40b28849eff990c8375a0a8e6b6dfbc5"),
    ("grype", "darwin", "arm64"): (_GRYPE + "darwin_arm64.tar.gz", "8bbb3c01695d1e954875cf9f7403c5d3cdb652caf763867955fad520e3cd6c00"),
    ("grype", "windows", "amd64"): (_GRYPE + "windows_amd64.zip", "24e19d6378782d2da343b80c632e342bcdd3bd1bf44e415a0ff81cf85ce1043a"),
    # sha256: https://github.com/projectdiscovery/katana/releases/download/v1.5.0/katana-{linux,mac,windows}-checksums.txt
    ("katana", "linux", "amd64"): (_KATANA + "linux_amd64.zip", "592890e5febaf5706d0a962d96299512418d6eccce6388cf1600e1f078ed359d"),
    ("katana", "linux", "arm64"): (_KATANA + "linux_arm64.zip", "ca03709887bbf23b2110d48bbf8aeacc5cb0915c8dda0f035dc79a53bcfd68e4"),
    ("katana", "darwin", "amd64"): (_KATANA + "macOS_amd64.zip", "9d8b0ada4bd0dba817df2bb8a39689b96d1f79d23ea11451a59ab2227de93f29"),
    ("katana", "darwin", "arm64"): (_KATANA + "macOS_arm64.zip", "6f4c437a06e383257554190f8bfecc5d42ae0a11b4912c94fa5e94a53655a43e"),
    ("katana", "windows", "amd64"): (_KATANA + "windows_amd64.zip", "fa2bb07fdfc4173fd5db16627b4ff5d573190e8ffef4de6d580c6660ff6bae17"),
    ("katana", "windows", "arm64"): (_KATANA + "windows_arm64.zip", "2c9f33a511225bf806e1c0ee034cb80a4ab00b8240a93e14da499011474c42bc"),
    # sha256: https://github.com/projectdiscovery/nuclei/releases/download/v3.4.7/nuclei_3.4.7_checksums.txt
    ("nuclei", "linux", "amd64"): (_NUCLEI + "linux_amd64.zip", "1eb0c78ab15c1a271ae4cc86c5d08cb386cda89e69ecb0cd1a4356da8abdf0dd"),
    ("nuclei", "linux", "arm64"): (_NUCLEI + "linux_arm64.zip", "5b46e7bde6b79a5bf0697d002139630e9f7f34dcb3ab95fc7cb980983d9cdb89"),
    ("nuclei", "darwin", "amd64"): (_NUCLEI + "macOS_amd64.zip", "68d8426cd2a32fc889e915f8527287a86af051f14648782a0d50fed7417ca402"),
    ("nuclei", "darwin", "arm64"): (_NUCLEI + "macOS_arm64.zip", "4cdb84f46251f529be8b09ebc52e8001bec0836712e878658230926fa7805883"),
    ("nuclei", "windows", "amd64"): (_NUCLEI + "windows_amd64.zip", "3461ee9f48e68095be0498f42cb4537f2cfbcb9fb3b8cb52bc3ec08cdc15824e"),
    # sha256: https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_checksums.txt
    ("ffuf", "linux", "amd64"): (_FFUF + "linux_amd64.tar.gz", "fc2c82736c14dcbea4daf3d3cf3878c1c4773008ba45c2bc0fceba7d17b40bb5"),
    ("ffuf", "linux", "arm64"): (_FFUF + "linux_arm64.tar.gz", "6ae920d09d5202762fca21967a460c6fb88135bdfa806bee4d3d2c430dcedeea"),
    ("ffuf", "darwin", "amd64"): (_FFUF + "macOS_amd64.tar.gz", "d2d8a561f166d34d60d90f2f9b0a7ebe1414c0836549a1292e8da3206ac8781d"),
    ("ffuf", "darwin", "arm64"): (_FFUF + "macOS_arm64.tar.gz", "df1fdfbdc7ab6abb54cdf212452d585121bf291512649cf36c43a18d849f960e"),
    ("ffuf", "windows", "amd64"): (_FFUF + "windows_amd64.zip", "c0aec0289f1963cfc38a204f9ebe97712441c670fa7d7aad145cf87b15f038d4"),
    ("ffuf", "windows", "arm64"): (_FFUF + "windows_arm64.zip", "b2038093c9cf888ceb7a8733650ae2441b1374ca750504b9b4e6c36372b947db"),
    # sha256: file <url>.sha256 cạnh mỗi bản trên binaries.sonarsource.com
    ("sonar-scanner", "linux", "amd64"): (_SONAR + "linux-x64.zip", "0b8a3049f0bd5de7abc1582c78c233960d3d4ed7cc983a1d1635e8552f8bb439"),
    ("sonar-scanner", "linux", "arm64"): (_SONAR + "linux-aarch64.zip", "f67819e7a52ed4c28b541baa5bca0621446314de148f889d7d2d7ff239808f0c"),
    ("sonar-scanner", "darwin", "amd64"): (_SONAR + "macosx-x64.zip", "471348fcb912584f093cebf28114322455979d2cceb1654e0a7990da50add94f"),
    ("sonar-scanner", "darwin", "arm64"): (_SONAR + "macosx-aarch64.zip", "583b1ed386b6f61ddfbb39c0ae169355e96a8e1852b0210a5a5ca4f7487347c1"),
    ("sonar-scanner", "windows", "amd64"): (_SONAR + "windows-x64.zip", "b7de8d75c43093e0353e6a3147c3720cafac1c38da96bc61123657197086a1c9"),
}

_MANUAL = {  # trang tải thủ công khi không có bản pin
    "trivy": "github.com/aquasecurity/trivy/releases",
    "grype": "github.com/anchore/grype/releases",
    "katana": "github.com/projectdiscovery/katana/releases",
    "nuclei": "github.com/projectdiscovery/nuclei/releases",
    "ffuf": "github.com/ffuf/ffuf/releases",
    "sonar-scanner": "docs.sonarsource.com/sonarqube/latest/analyzing-source-code/scanners/sonarscanner",
}

# Wordlist (dữ liệu): cùng tag với api/Dockerfile, kiểm đúng commit trước khi chép vào /usr/share.
SECLISTS_TAG = "2026.2"
SECLISTS_COMMIT = "145f1f45ba7bc5fd6b3966d3a79bf95654deb20e"
SECLISTS_DIR = "/usr/share/seclists"

# nuclei-templates: pin theo COMMIT (cùng commit với docker/pentest-runner) + sha256 của archive.
# GitHub không phát hành checksum cho archive: sha256 do dự án ghi lại sau khi đối chiếu cây file trong
# archive trùng cây git của commit. Archive đổi → sai sha256 → không cài. Đổi bản: sửa 3 giá trị này,
# ARG NUCLEI_TEMPLATES_* trong api/Dockerfile và NUCLEI_TEMPLATES_COMMIT trong docker/pentest-runner.
NUCLEI_TEMPLATES_VERSION = "10.5.2"
NUCLEI_TEMPLATES_COMMIT = "5442582a875f96887bfe403c6de562de460897e7"
NUCLEI_TEMPLATES_SHA256 = "bf1fc3c85b5009f215157ad91811d4f186ffa68e4b816ffb32806f7f39483143"
NUCLEI_TEMPLATES_URL = f"https://github.com/projectdiscovery/nuclei-templates/archive/{NUCLEI_TEMPLATES_COMMIT}.tar.gz"
_TEMPLATES_MARKER = ".vulnguard-pin"

GROUPS = [
    ("sast", "SAST — quét source code (semgrep*, bandit)"),
    ("sca", "SCA — quét thư viện/CVE (trivy, pip-audit)"),
    ("secrets", "Secrets — lộ khoá/mật khẩu (detect-secrets, gitleaks)"),
    ("iac", "IaC — Terraform/K8s/Dockerfile (checkov, hadolint)"),
    ("container", "Container — quét image (grype)"),
    ("web", "Web/DAST — crawl + quét web (katana, nuclei)"),
    ("pentest", "Pentest Agent — tấn công (nmap, ffuf, sqlmap)"),
    ("ai", "AI local (tuỳ chọn) — Ollama"),
    ("sonar", "SonarQube scanner CLI (SAST sâu — cần server Sonar)"),
]
ALL_TOOLS = ["semgrep", "bandit", "trivy", "pip-audit", "gitleaks", "detect-secrets",
             "checkov", "hadolint", "grype", "katana", "nuclei", "nmap", "ffuf", "sqlmap", "ollama", "sonar-scanner"]


def venv_python() -> str:
    sub = "Scripts" if IS_WIN else "bin"
    return str(ROOT / ".venv" / sub / ("python.exe" if IS_WIN else "python"))


def bin_dir() -> Path:
    if IS_WIN:
        d = Path(os.environ.get("LOCALAPPDATA", ROOT)) / "VulnGuard" / "bin"
    else:
        # 1.6: bản tải đã pin được đặt vào đây, ưu tiên không dùng sudo → nếu
        # /usr/local/bin không ghi trực tiếp được thì dùng ~/.local/bin cho chắc.
        d = Path("/usr/local/bin")
        if not os.access(d, os.W_OK):
            d = Path.home() / ".local" / "bin"
    d.mkdir(parents=True, exist_ok=True)
    return d


def has(tool) -> bool:
    return shutil.which(tool) is not None or shutil.which(tool + EXE) is not None


def run(cmd, **kw):
    return subprocess.run(cmd, **kw).returncode == 0


def pkg_mgr():
    for pm in ("brew", "apt-get", "dnf", "yum", "winget", "choco"):
        if shutil.which(pm):
            return pm
    return None


def sys_install(*pkgs) -> bool:
    pm = pkg_mgr()
    sudo = [] if (IS_WIN or os.geteuid() == 0) else (["sudo"] if shutil.which("sudo") else [])
    try:
        if pm == "brew":
            return run(["brew", "install", *pkgs], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if pm == "apt-get":
            return run([*sudo, "apt-get", "install", "-y", *pkgs], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if pm in ("dnf", "yum"):
            return run([*sudo, pm, "install", "-y", *pkgs], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if pm == "winget":
            return run(["winget", "install", "-e", "--silent", *pkgs], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if pm == "choco":
            return run(["choco", "install", "-y", *pkgs], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass
    return False


def pip_install(tool) -> bool:
    """Cài một scanner Python từ lockfile có hash vào venv RIÊNG (.venv/tools/<tool>), rồi đưa lệnh
    vào .venv/bin. Venv riêng: các scanner không chia sẻ dependency với app hay với nhau (N-4)."""
    lock = ROOT / "scripts" / f"tool-requirements-{tool}.txt"
    sub = "Scripts" if IS_WIN else "bin"
    vdir = ROOT / ".venv" / "tools" / tool
    vpy = vdir / sub / ("python.exe" if IS_WIN else "python")
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    ok = ((vpy.exists() or run([venv_python(), "-m", "venv", str(vdir)], **quiet))
          and run([str(vpy), "-m", "pip", "install", "-q", "--require-hashes", "-r", str(lock)], **quiet)
          and _expose(tool, vdir / sub, ROOT / ".venv" / sub))
    g(f"  ✓ {tool}") if ok else y(f"  ⚠ pip {tool} lỗi")
    return ok


def _expose(tool, src_dir: Path, bin_path: Path) -> bool:
    """Đưa lệnh của venv riêng ra thư mục bin của app (nằm trong PATH của run.sh / run.ps1)."""
    try:
        if not IS_WIN:
            link = bin_path / tool
            link.unlink(missing_ok=True)
            link.symlink_to(src_dir / tool)
            return (src_dir / tool).exists()
        found = False
        for ext in (".exe", ".cmd"):
            src = src_dir / (tool + ext)
            if not src.exists():
                continue
            if ext == ".exe":   # launcher của pip nhúng đường dẫn python tuyệt đối → chép được
                shutil.copy2(src, bin_path / src.name)
            else:
                (bin_path / src.name).write_text(f'@call "{src}" %*\n', encoding="utf-8")
            found = True
        return found
    except OSError:
        return False


def _nuclei_config_dir() -> Path:
    """Thư mục cấu hình của nuclei (nơi nó đọc .nuclei-ignore)."""
    if os.environ.get("NUCLEI_CONFIG_DIR"):
        return Path(os.environ["NUCLEI_CONFIG_DIR"])
    if IS_WIN:
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    elif IS_MAC:
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "nuclei"


def install_nuclei_templates(dest: Path = None) -> bool:
    """Tải nuclei-templates đã pin, kiểm sha256 rồi đặt vào ~/nuclei-templates (mặc định của nuclei).
    Không đụng vào thư mục template do người dùng tự quản (không có dấu pin của VulnGuard)."""
    dest = dest or Path.home() / "nuclei-templates"
    marker = dest / _TEMPLATES_MARKER
    if dest.exists():
        if not marker.is_file():
            y(f"  ⚠ nuclei-templates: {dest} đã có sẵn (không do VulnGuard cài) — giữ nguyên. "
              "Muốn dùng bản pin: đổi tên thư mục đó rồi chạy lại.")
            return False
        if marker.read_text(encoding="utf-8").strip() == NUCLEI_TEMPLATES_COMMIT:
            g(f"  ✓ nuclei-templates {NUCLEI_TEMPLATES_VERSION}")
            return True
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dest.parent) as td:
            arc, stage = Path(td) / "t.tgz", Path(td) / "templates"
            if not fetch_verified(NUCLEI_TEMPLATES_URL, NUCLEI_TEMPLATES_SHA256, arc):
                return False
            stage.mkdir()
            with tarfile.open(arc) as t:
                members = t.getmembers()
                if any(_unsafe_member(i.name) or not (i.isfile() or i.isdir()) for i in members):
                    raise ValueError("Archive chứa mục không an toàn")
                for info in members:
                    parts = info.name.split("/")[1:]   # bỏ thư mục gốc nuclei-templates-<commit>/
                    if not info.isfile() or not parts:
                        continue
                    if parts[0].startswith(".") and parts != [".nuclei-ignore"]:
                        continue                       # .github, .review-bot… không phải template
                    target = stage.joinpath(*parts)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with t.extractfile(info) as src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
            # Danh sách loại trừ mặc định (dos, fuzz…): nuclei đọc từ thư mục cấu hình, không từ template.
            config = _nuclei_config_dir()
            config.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(stage / ".nuclei-ignore", config / ".nuclei-ignore")
            (stage / _TEMPLATES_MARKER).write_text(NUCLEI_TEMPLATES_COMMIT + "\n", encoding="utf-8")
            if dest.exists():
                shutil.rmtree(dest)
            stage.rename(dest)
    except Exception as e:
        y(f"  ⚠ nuclei-templates: cài thất bại ({type(e).__name__}: {e})")
        return False
    g(f"  ✓ nuclei-templates {NUCLEI_TEMPLATES_VERSION}")
    return True


def fetch_verified(url: str, sha256: str, dest: Path) -> bool:
    """Tải url vào dest và so sha256. Tải lỗi hoặc sai checksum → xoá dest, trả False."""
    digest = hashlib.sha256()
    try:
        with urllib.request.urlopen(url, timeout=60) as resp, open(dest, "wb") as out:
            for chunk in iter(lambda: resp.read(1 << 20), b""):
                digest.update(chunk)
                out.write(chunk)
    except Exception as e:
        dest.unlink(missing_ok=True)
        y(f"  ⚠ Tải thất bại: {url} ({type(e).__name__}: {e})")
        return False
    if not hmac.compare_digest(digest.hexdigest(), sha256.lower()):
        dest.unlink(missing_ok=True)
        y(f"  ⚠ Sai sha256 — đã xoá file, không cài: {url}\n"
          f"      mong đợi {sha256}\n      nhận     {digest.hexdigest()}")
        return False
    return True


def pinned(tool):
    """(url, sha256) cho máy này, hoặc None kèm cảnh báo cài thủ công."""
    entry = _PINNED.get((tool, OSKEY, ARCH))
    if entry is None:
        y(f"  ⚠ {tool}: không có bản pin cho {OSKEY}/{ARCH} — cài thủ công từ {_MANUAL[tool]}")
    return entry


def _unsafe_member(name: str) -> bool:
    n = name.replace("\\", "/")
    return n.startswith("/") or ".." in n.split("/") or n[1:2] == ":"


def _extract_member(arc: Path, url: str, member: str, target: Path) -> bool:
    """Rút đúng một file thường tên `member`[.exe] ra `target`. Archive có đường dẫn lạ → lỗi."""
    wanted = (member, member + ".exe")
    if url.endswith(".zip"):
        with zipfile.ZipFile(arc) as z:
            if any(_unsafe_member(n) for n in z.namelist()):
                raise ValueError("Archive chứa đường dẫn không an toàn")
            name = next((n for n in z.namelist() if Path(n).name in wanted), None)
            if not name:
                return False
            with z.open(name) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
        return True
    with tarfile.open(arc) as t:
        members = t.getmembers()
        if any(_unsafe_member(i.name) for i in members):
            raise ValueError("Archive chứa đường dẫn không an toàn")
        info = next((i for i in members if i.isfile() and Path(i.name).name in wanted), None)
        if not info:
            return False
        with t.extractfile(info) as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst)
    return True


def download_bin(tool) -> bool:
    """Tải archive đã pin, kiểm sha256 rồi mới rút binary `tool` vào bin_dir."""
    entry = pinned(tool)
    if entry is None:
        return False
    url, sha256 = entry
    try:
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "arc"
            if not fetch_verified(url, sha256, arc):
                return False
            target = Path(td) / (tool + EXE)
            if not _extract_member(arc, url, tool, target):
                y(f"  ⚠ {tool}: không thấy binary trong archive")
                return False
            if not IS_WIN:
                os.chmod(target, 0o755)
            _place(target, bin_dir() / (tool + EXE))
        return True
    except Exception as e:
        y(f"  ⚠ {tool}: cài thất bại ({type(e).__name__}: {e})")
        return False


def _place(src: Path, dest: Path):
    try:
        shutil.move(str(src), str(dest))
    except PermissionError:
        subprocess.run(["sudo", "mv", str(src), str(dest)], check=True)


def _install_sonar_scanner() -> bool:
    """Giải nén toàn bộ SonarScanner CLI (kèm JRE) đã kiểm sha256 vào bin_dir/.. rồi link bin."""
    entry = pinned("sonar-scanner")
    if entry is None:
        return False
    url, sha256 = entry
    inner_name = f"sonar-scanner-{_SONAR_V}-{url[len(_SONAR):-len('.zip')]}"
    try:
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "s.zip"
            if not fetch_verified(url, sha256, arc):
                return False
            dest_root = bin_dir().parent / "sonar-scanner"
            dest_root.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(arc) as z:
                root_abs = str(dest_root.resolve())
                for member in z.infolist():
                    target = (dest_root / member.filename).resolve()
                    # chống zip-slip: member phải nằm trong dest_root
                    if str(target) != root_abs and not str(target).startswith(root_abs + os.sep):
                        raise ValueError(f"Archive member thoát thư mục: {member.filename}")
                for member in z.infolist():
                    path = z.extract(member, dest_root)
                    # zipfile bỏ quyền thực thi → JRE đi kèm (jre/bin/java) sẽ không chạy được
                    if not IS_WIN and not member.is_dir() and (member.external_attr >> 16) & 0o111:
                        os.chmod(path, 0o755)
        inner = dest_root / inner_name
        launcher = inner / "bin" / ("sonar-scanner.bat" if IS_WIN else "sonar-scanner")
        if not launcher.exists():
            return False
        if not IS_WIN:
            os.chmod(launcher, 0o755)
            link = bin_dir() / "sonar-scanner"
            if link.exists() or link.is_symlink():
                link.unlink()
            link.symlink_to(launcher)
        else:
            # Windows: thêm thư mục bin vào PATH người dùng là trách nhiệm user; báo đường dẫn
            print(f"    (Windows: thêm vào PATH: {inner / 'bin'})")
        return True
    except Exception as e:
        y(f"  ⚠ sonar-scanner: cài thất bại ({type(e).__name__}: {e})")
        return False


def _install_seclists() -> bool:
    """Clone SecLists đúng tag bằng user thường, kiểm commit, rồi mới chép vào /usr/share (sudo)."""
    sudo = [] if os.geteuid() == 0 else ["sudo"]
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    try:
        # Tạm trong HOME: /tmp có thể là tmpfs quá nhỏ cho bộ wordlist.
        with tempfile.TemporaryDirectory(dir=Path.home()) as td:
            src = Path(td) / "seclists"
            if not run(["git", "clone", "--depth", "1", "--branch", SECLISTS_TAG,
                        "https://github.com/danielmiessler/SecLists.git", str(src)], **quiet):
                return False
            head = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"],
                                  capture_output=True, text=True).stdout.strip()
            if head != SECLISTS_COMMIT:
                y(f"  ⚠ SecLists: tag {SECLISTS_TAG} không trỏ đúng commit đã pin — không cài")
                return False
            return run([*sudo, "cp", "-R", str(src), SECLISTS_DIR], **quiet)
    except OSError:
        return False


def install_group(key):
    if key == "sast":
        if IS_WIN:
            y("  ⚠ semgrep không chạy native trên Windows — dùng Docker/WSL cho SAST semgrep.")
        else:
            pip_install("semgrep")
        pip_install("bandit")
    elif key == "sca":
        pip_install("pip-audit")
        if not has("trivy"):
            if sys_install("trivy") or download_bin("trivy"):
                g("  ✓ trivy")
            else:
                y("  ⚠ trivy — cài thủ công (github.com/aquasecurity/trivy)")
    elif key == "secrets":
        # detect-secrets nằm trong lockfile của app (api/requirements.txt) — ensure_venv đã cài.
        if not has("gitleaks"):
            y("  ⚠ gitleaks — tải binary tại github.com/gitleaks/gitleaks/releases") if not sys_install("gitleaks") else g("  ✓ gitleaks")
    elif key == "iac":
        pip_install("checkov")
        if not has("hadolint"):
            g("  ✓ hadolint") if sys_install("hadolint") else y("  ⚠ hadolint — github.com/hadolint/hadolint/releases")
    elif key == "container":
        if not has("grype"):
            if sys_install("grype") or download_bin("grype"):
                g("  ✓ grype")
            else:
                y("  ⚠ grype — github.com/anchore/grype/releases")
    elif key == "web":
        for t in ("katana", "nuclei"):
            if has(t):
                continue
            g(f"  ✓ {t}") if download_bin(t) else y(f"  ⚠ {t} — github.com/projectdiscovery/{t}/releases")
        if has("nuclei"):
            install_nuclei_templates()
    elif key == "pentest":
        for t in ("nmap", "sqlmap"):
            if not has(t):
                g(f"  ✓ {t}") if sys_install(t) else y(f"  ⚠ {t} — cài qua {pkg_mgr() or 'trình quản lý gói'}" + (" / nmap.org" if t == "nmap" else ""))
        if not has("ffuf"):
            g("  ✓ ffuf") if (sys_install("ffuf") or download_bin("ffuf")) else y("  ⚠ ffuf — github.com/ffuf/ffuf/releases")
        if not IS_WIN and not IS_MAC and not Path(SECLISTS_DIR).exists():
            if not _install_seclists():
                y("  ⚠ SecLists — cài thủ công (github.com/danielmiessler/SecLists) vào " + SECLISTS_DIR)
    elif key == "sonar":
        if has("sonar-scanner"):
            return
        if IS_MAC and pkg_mgr() == "brew":
            g("  ✓ sonar-scanner") if sys_install("sonar-scanner") else y("  ⚠ sonar-scanner — brew install sonar-scanner")
        elif _install_sonar_scanner():
            g("  ✓ sonar-scanner")
        else:
            y("  ⚠ sonar-scanner — tải tại " + _MANUAL["sonar-scanner"])
    elif key == "ai":
        if not has("ollama"):
            # Không chạy script cài của upstream: không có checksum theo phiên bản để kiểm.
            y("  ⚠ Tải Ollama tại ollama.com/download (rồi: ollama pull llama3.2)")


def check_tools():
    hr(); g("Trạng thái công cụ:")
    for t in ALL_TOOLS:
        print(("  " + _c("32", "✓") + " " + t) if has(t) else ("  " + _c("31", "✗") + " " + t))
    hr()


def pdf_engine_check(strict: bool = False) -> bool:
    """Chạy self-test PDF (Typst) bằng Python của venv. In 'PDF engine: typst X OK' hoặc lỗi + lệnh sửa."""
    if IS_WIN and platform.machine().upper() in ("ARM64", "AARCH64"):
        y("  ⚠ PDF engine: Windows ARM64 chưa có wheel typst — dùng Python x64 hoặc Docker.")
    py = venv_python() if (ROOT / ".venv").exists() else sys.executable
    res = subprocess.run([py, "-m", "scanner.pdf.selftest", "--quiet"], cwd=str(ROOT),
                         capture_output=True, text=True)
    out = (res.stdout + res.stderr).strip()
    if res.returncode == 0:
        g("  " + (out.splitlines() or ["PDF engine OK"])[-1])
        return True
    r("  ✗ PDF engine (Typst) lỗi:")
    print("\n".join("    " + ln for ln in out.splitlines()[-8:]))
    y(f"  → Sửa: {py} -m pip install --require-hashes -r api/requirements.txt  (Windows ARM64: dùng Python x64 hoặc Docker)")
    return False


def ensure_venv():
    if not Path(".venv").exists():
        g("Tạo virtualenv + cài API dependencies…")
        run([sys.executable, "-m", "venv", ".venv"])
    ok = run([venv_python(), "-m", "pip", "install", "-q", "--require-hashes", "-r", "api/requirements.txt"],
             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    g("✓ Python dependencies") if ok else y("⚠ Lỗi cài deps — chạy: " + venv_python() + " -m pip install --require-hashes -r api/requirements.txt")


def set_env():
    envfile = ROOT / ".env"
    if envfile.exists():
        for line in envfile.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())
    db = (ROOT / "storage" / "db" / "vulnguard.db").as_posix()
    os.environ.setdefault("DATABASE_URL", f"sqlite:///{db}")
    os.environ.setdefault("AI_CONFIG_FILE", str(ROOT / "storage" / "ai_config.json"))
    os.environ.setdefault("AUTH_ENABLED", "true")
    os.environ.setdefault("APP_ENV", "production")
    os.environ.setdefault("DEPLOY_MODE", "native")
    (ROOT / "storage" / "db").mkdir(parents=True, exist_ok=True)


def bootstrap_admin(email, skip):
    if skip:
        return
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    subprocess.run([venv_python(), "-m", "scripts.bootstrap_admin", email], env=env)


_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def resolve_bind_host(environ=None):
    """Host uvicorn sẽ bind (B-5/M-2). Mặc định loopback; từ chối mở ra ngoài khi AUTH_ENABLED=false."""
    env = os.environ if environ is None else environ
    host = (env.get("VULNGUARD_BIND") or env.get("VULNGUARD_HOST") or "127.0.0.1").strip()
    auth_on = (env.get("AUTH_ENABLED") or "true").strip().lower() not in ("false", "0", "no", "off")
    if not auth_on and host not in _LOOPBACK_HOSTS:
        raise SystemExit(
            f"❌ AUTH_ENABLED=false không được phép khi VULNGUARD_BIND={host} (mở ra mạng không xác thực). "
            "Bật AUTH_ENABLED=true hoặc dùng VULNGUARD_BIND=127.0.0.1.")
    return host


def run_prod():
    port = os.environ.get("VULNGUARD_PORT", "8080")
    host = resolve_bind_host()
    hr(); g(f"  VulnGuard PRODUCTION: http://{host}:{port}")
    g("  Dùng email/mật khẩu ADMIN ở trên để đăng nhập. (Ctrl+C để dừng)"); hr()
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    os.execve(venv_python(), [venv_python(), "-m", "uvicorn", "api.main:app",
              "--host", host, "--port", port, "--workers", "1"], env) if not IS_WIN else \
        subprocess.call([venv_python(), "-m", "uvicorn", "api.main:app", "--host", host, "--port", port, "--workers", "1"], env=env)


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--mode", choices=["docker", "native"])
    ap.add_argument("--tools", default=None, help="vd: sast,sca,web,pentest  hoặc  all / none")
    ap.add_argument("--no-run", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--docker", action="store_true")
    ap.add_argument("--admin-email", default=None)
    ap.add_argument("--skip-admin", action="store_true")
    ap.add_argument("--nuclei-templates", action="store_true", help="chỉ cài nuclei-templates đã pin")
    a = ap.parse_args()
    interactive = a.tools is None and a.mode is None and not a.docker

    if a.nuclei_templates:
        sys.exit(0 if install_nuclei_templates() else 1)

    if a.check:
        check_tools()
        sys.exit(0 if pdf_engine_check() else 1)

    g("🛡️  VulnGuard — Cài đặt"); hr()
    print(f"OS: {platform.system()} ({ARCH}) · Trình quản lý gói: {pkg_mgr() or 'không rõ'}")

    mode = "docker" if a.docker else a.mode
    if mode is None and interactive:
        print("\nChọn cách chạy:\n  1) Docker Compose (gọn nhất, chạy GIỐNG NHAU trên mọi OS)\n  2) Native (Python venv + tự chọn công cụ)")
        mode = "native" if input("Lựa chọn [1]: ").strip() == "2" else "docker"
    mode = mode or "docker"

    if mode == "docker":
        if not shutil.which("docker"):
            r("❌ Chưa có Docker. Cài Docker Desktop (mac/win) hoặc docker-ce (linux) rồi chạy lại."); sys.exit(1)
        if not (ROOT / ".env").exists() and (ROOT / ".env.example").exists():
            shutil.copy(".env.example", ".env"); y("Đã tạo .env — sửa SCAN_WORKSPACE trỏ thư mục source.")
        g("Build image (gồm toàn bộ scanner + nmap/nuclei/ffuf/sqlmap)…")
        if run(["docker", "compose", "build"]) and not a.no_run:
            run(["docker", "compose", "up", "-d"])
            g(f"✅ http://localhost:{os.environ.get('VULNGUARD_PORT','8080')} — tạo ADMIN ở trang đăng nhập.")
        return

    # ── Native ──
    if not shutil.which("python3") and not shutil.which("python"):
        r("❌ Cần Python 3.11+."); sys.exit(1)
    ensure_venv()

    tools = a.tools
    if tools is None and interactive:
        print("\nChọn nhóm công cụ cần cài (bỏ qua nếu chỉ xem UI / Document Review):")
        for i, (k, d) in enumerate(GROUPS, 1):
            print(f"  {i}) {d}")
        print("  a) Tất cả (trừ AI)   n) Không cài thêm")
        sel = input("Nhập số cách nhau bởi dấu cách (vd: 1 2 6 7), hoặc a/n [a]: ").strip() or "a"
        if sel == "n":
            tools = ""
        elif sel == "a":
            tools = "sast sca secrets iac container web pentest"
        else:
            picked = [GROUPS[int(x) - 1][0] for x in sel.replace(",", " ").split() if x.isdigit() and 1 <= int(x) <= len(GROUPS)]
            tools = " ".join(picked)
    tools = (tools or "").replace(",", " ")
    if tools.strip() == "all":
        tools = "sast sca secrets iac container web pentest"
    if tools.strip() == "none":
        tools = ""

    if tools.strip():
        hr()
        for k in tools.split():
            desc = dict(GROUPS).get(k, k)
            g(f"▶ {desc}")
            install_group(k)
        hr()

    set_env()   # mặc định storage ngay trong thư mục cài — chạy được ở bất kỳ đâu
    check_tools()
    pdf_engine_check()

    email = a.admin_email or os.environ.get("ADMIN_EMAIL")
    if not email and interactive and not a.skip_admin:
        email = input("Email ADMIN [admin@vulnguard.local]: ").strip()
    email = email or "admin@vulnguard.local"
    g("Tạo tài khoản ADMIN (sinh mật khẩu ngẫu nhiên nếu chưa có)…")
    bootstrap_admin(email, a.skip_admin)

    if not a.no_run:
        run_prod()
    else:
        g("✅ Cài xong. Chạy app: python3 scripts/setup.py --mode native --no-run  (hoặc bash run.sh / .\\run.ps1)")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print()
