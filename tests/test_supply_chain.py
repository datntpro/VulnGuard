"""PR-H: Docker hardening + supply chain (N-5, N-9, L-5, B-6) — kiểm tra tĩnh trên file cấu hình.

Mỗi test tái hiện PoC của reverify: ``:ro`` docker.sock vẫn cho tạo container privileged,
``curl | sh`` không pin, dependency ``>=`` trôi phiên bản, v.v.
"""
import ast
import hashlib
import importlib.util
import io
import os
import re
import shutil
import stat
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def _code_lines(rel):
    """Dòng không phải comment."""
    return [ln for ln in _read(rel).splitlines() if not ln.strip().startswith("#")]


# ── N-5: docker.sock ──────────────────────────────────────────────
def test_default_compose_has_no_docker_socket():
    code = "\n".join(_code_lines("docker-compose.yml"))
    assert "docker.sock" not in code
    assert "DOCKER_SOCK" not in code


def test_local_images_override_uses_pinned_readonly_socket_proxy():
    text = _read("docker-compose.local-images.yml")
    code = "\n".join(_code_lines("docker-compose.local-images.yml"))
    assert re.search(r"image:\s*tecnativa/docker-socket-proxy:\S+@sha256:[0-9a-f]{64}", code)
    for flag in ("POST=0", "CONTAINERS=0", "EXEC=0", "BUILD=0", "IMAGES=1"):
        assert flag in code, flag
    assert "DOCKER_HOST=tcp://docker-socket-proxy:2375" in code
    assert "ports:" not in code, "proxy port must not be published"
    assert "read_only: true" in code and "no-new-privileges:true" in code
    # app không được mount socket trong override
    app_block = text.split("\n  vulnguard:")[1]
    assert "docker.sock" not in app_block


# ── N-9: storage ownership ────────────────────────────────────────
def test_compose_no_chmod_777_hint():
    assert "chmod -R 777" not in _read("docker-compose.yml")
    assert "chown -R 10001:10001 storage" in _read("docker-compose.yml")


def _run_entrypoint(storage: Path):
    env = dict(os.environ, VULNGUARD_STORAGE_DIR=str(storage))
    return subprocess.run(["sh", str(ROOT / "api/docker-entrypoint.sh"), "echo", "started"],
                          capture_output=True, text=True, env=env)


def test_entrypoint_ok_when_storage_writable(tmp_path):
    (tmp_path / "db").mkdir()
    r = _run_entrypoint(tmp_path)
    assert r.returncode == 0 and "started" in r.stdout


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root bỏ qua quyền ghi")
def test_entrypoint_explains_chown_when_storage_not_writable(tmp_path):
    db = tmp_path / "db"
    db.mkdir()
    db.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        r = _run_entrypoint(tmp_path)
    finally:
        db.chmod(stat.S_IRWXU)
    assert r.returncode == 1
    assert "chown -R 10001:10001 storage" in r.stderr
    assert "started" not in r.stdout


def test_entrypoint_is_wired_in_dockerfile():
    d = _read("api/Dockerfile")
    assert "docker-entrypoint.sh" in d and re.search(r"^ENTRYPOINT\s", d, re.M)
    assert os.access(ROOT / "api/docker-entrypoint.sh", os.X_OK)


# ── L-5: binaries ─────────────────────────────────────────────────
def _dockerfile_run_blocks():
    """Gộp các dòng nối bằng '\\' thành từng lệnh RUN."""
    text = _read("api/Dockerfile")
    blocks, cur = [], None
    for ln in text.splitlines():
        if cur is None and ln.startswith("RUN "):
            cur = ln
        elif cur is not None:
            cur += "\n" + ln
        else:
            continue
        if not ln.rstrip().endswith("\\"):
            blocks.append(cur)
            cur = None
    return blocks


def test_no_pipe_to_shell_installers():
    for b in _dockerfile_run_blocks():
        assert not re.search(r"\|\s*(sh|bash)\b", b), b[:200]
    assert "install.sh" not in "\n".join(_code_lines("api/Dockerfile"))


def test_every_downloaded_binary_is_checksummed():
    for b in _dockerfile_run_blocks():
        if re.search(r"\bcurl\b", b) and "http" in b:
            assert "sha256sum -c" in b, f"binary không kiểm sha256:\n{b[:300]}"


@pytest.mark.parametrize("tool", ["trivy", "gitleaks", "grype", "hadolint", "katana", "nuclei", "ffuf", "sonar"])
def test_per_arch_sha256_args(tool):
    d = _read("api/Dockerfile")
    for arch in ("AMD64", "ARM64"):
        m = re.search(rf"^ARG {tool.upper()}_SHA256_{arch}=([0-9a-f]{{64}})$", d, re.M)
        assert m, f"{tool} thiếu ARG sha256 {arch}"


def test_core_scanners_fail_the_build():
    for b in _dockerfile_run_blocks():
        if any(f"/{t}" in b or f"{t}.tgz" in b for t in ("trivy", "gitleaks", "grype", "hadolint")) and "curl" in b:
            assert "|| echo" not in b, b[:200]
            assert "set -eu" in b, b[:200]


def test_trivy_not_from_unpinned_apt():
    code = "\n".join(_code_lines("api/Dockerfile"))
    assert "apt-get install -y trivy" not in code
    assert "trivy-repo" not in code


def test_seclists_pinned_to_tag():
    d = _read("api/Dockerfile")
    m = re.search(r"git clone[^\n]*SecLists", d)
    assert m and "--branch" in m.group(0)


def test_no_floating_version_defaults():
    d = _read("api/Dockerfile")
    assert "NUCLEI_VERSION=" in d and re.search(r"ARG GRYPE_VERSION=\d", d)


# ── B-6: lockfiles ────────────────────────────────────────────────
def _lock_entries(rel):
    """[(name, version, has_hash)] từ lockfile pip-compile."""
    entries, cur = [], None
    for ln in _read(rel).splitlines():
        m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]+\])?==([^\s;\\]+)", ln)
        if m:
            cur = [m.group(1).lower(), m.group(3), False]
            entries.append(cur)
        elif cur and "--hash=sha256:" in ln:
            cur[2] = True
    return entries


def test_app_requirements_is_hash_locked():
    entries = _lock_entries("api/requirements.txt")
    assert len(entries) > 30
    assert all(h for _, _, h in entries), [n for n, _, h in entries if not h]
    code = [ln for ln in _code_lines("api/requirements.txt") if ln.strip()]
    assert not any(">=" in ln or "<" in ln.split(";")[0] for ln in code if "==" not in ln and not ln.strip().startswith(("--", "#")))


def test_requirements_in_is_source_and_has_detect_secrets():
    src = _read("api/requirements.in")
    assert "fastapi" in src and "detect-secrets" in src
    assert "detect-secrets" in {n for n, _, _ in _lock_entries("api/requirements.txt")}


@pytest.mark.parametrize("rel", ["api/requirements.txt", "requirements-dev.txt"])
def test_lock_is_universal(rel):
    """Lockfile compile thiếu --universal mất marker nền tảng → cài Native trên Windows hỏng."""
    pins = {ln.split("==")[0]: ln for ln in _read(rel).splitlines() if "==" in ln and not ln.startswith("#")}
    for name in ("colorama", "pywin32"):
        assert "sys_platform == 'win32'" in pins[name]
    assert "sys_platform != 'win32'" in pins["uvloop"]


def test_scanner_clis_not_in_app_environment():
    names = {n for n, _, _ in _lock_entries("api/requirements.txt")}
    for tool in ("bandit", "checkov", "pip-audit", "semgrep"):
        assert tool not in names, f"{tool} phải ở venv riêng (docker/scanners/)"


@pytest.mark.parametrize("tool", ["bandit", "checkov", "pip-audit", "semgrep"])
def test_scanner_venv_lock_present_and_hashed(tool):
    entries = _lock_entries(f"docker/scanners/{tool}.txt")
    assert any(n == tool for n, _, _ in entries)
    assert all(h for _, _, h in entries)


def test_dockerfile_installs_with_require_hashes_once():
    d = "\n".join(_code_lines("api/Dockerfile"))
    pips = re.findall(r"pip install[^\n]*", d)
    assert pips and all("--require-hashes" in p for p in pips), pips
    assert d.count("-r requirements.txt") == 1  # cài một lần (không "re-install")
    assert "Re-install" not in _read("api/Dockerfile")


def test_all_requirement_files_pinned():
    assert "--hash=sha256:" in _read("requirements-dev.txt")
    assert "--hash=sha256:" in _read("coworker_host/requirements.txt")
    dev = {n for n, _, _ in _lock_entries("requirements-dev.txt")}
    assert {"pytest", "bandit"} <= dev


def test_ci_installs_from_lock_and_audits():
    ci = _read(".github/workflows/ci.yml")
    assert "--require-hashes -r requirements-dev.txt" in ci
    assert "pip-audit" in ci and "api/requirements.txt" in ci


def test_dependabot_covers_docker_and_actions():
    d = _read(".github/dependabot.yml")
    assert "package-ecosystem: docker" in d and "package-ecosystem: github-actions" in d


def test_image_python_minor_matches_scanner_locks_and_ci():
    m = re.search(r"^FROM python:(3\.\d+)-slim", _read("api/Dockerfile"), re.M)
    assert m, "api/Dockerfile must start from python:3.X-slim"
    minor = m.group(1)
    for t in ("bandit", "checkov", "pip-audit", "semgrep"):
        head = "\n".join(_read(f"docker/scanners/{t}.txt").splitlines()[:2])
        assert f"--python-version {minor} " in head and "--python-platform linux" in head, (t, head)
    ci = _read(".github/workflows/ci.yml")
    assert re.findall(r'python-version: "(3\.\d+)"', ci) == [minor, minor], "ci.yml test job interpreters"


def test_kb_sign_lock_is_capped_below_51_and_not_exact():
    spec = [ln for ln in _code_lines(".github/kb-sign-requirements.in") if ln.strip()]
    assert len(spec) == 1 and spec[0].startswith("cryptography")
    assert "==" not in spec[0] and "<51" in spec[0]
    m = re.search(r">=\s*(\d+)\.(\d+)\.(\d+)", spec[0])
    assert m and tuple(map(int, m.groups())) >= (50, 0, 2), spec[0]
    pins = {n: v for n, v, _ in _lock_entries(".github/kb-sign-requirements.txt")}
    assert pins["cryptography"].startswith("50."), pins
    assert "--hash=sha256:" in _read(".github/kb-sign-requirements.txt")


def _ci_steps():
    """(name, text of the step without comment lines) for every step of ci.yml."""
    out = []
    for chunk in re.split(r"(?m)^      - name: ", _read(".github/workflows/ci.yml"))[1:]:
        name, _, body = chunk.partition("\n")
        out.append((name, "\n".join(ln for ln in body.splitlines() if not ln.strip().startswith("#"))))
    return out


def test_ci_audits_the_kb_sign_lock():
    steps = [(n, b) for n, b in _ci_steps() if "kb-sign-requirements.txt" in b]
    assert len(steps) == 1, steps
    name, body = steps[0]
    assert re.search(r"pip-audit\"? -r \.github/kb-sign-requirements\.txt --require-hashes", body)
    # its own step that still runs when the api audit fails, and it must not be able to pass silently
    assert "if: ${{ !cancelled() }}" in body
    assert "api/requirements.txt" not in body


def test_ci_audit_steps_cannot_pass_silently():
    # comments are stripped first: a mention of `|| true` in a comment must neither fail nor satisfy this
    steps = [(n, b) for n, b in _ci_steps() if "pip-audit" in b or "audit_scanner_locks" in b]
    assert len(steps) >= 3, [n for n, _ in steps]
    for name, body in steps:
        assert not _SILENT.search(body), name
        assert "set +e" not in body, name
    # a job-level continue-on-error would make every step of the job advisory
    header = "\n".join(ln for ln in _read(".github/workflows/ci.yml").split("\n      - name: ", 1)[0].splitlines()
                       if not ln.strip().startswith("#"))
    assert "continue-on-error" not in header


_SILENT = re.compile(r"\|\|\s*(true|:|exit\s+0)\b|\|\|\s*:(\s|$)|continue-on-error")


@pytest.mark.parametrize("bad", ["pip-audit x || true", "pip-audit x || :", "pip-audit x || exit 0",
                                 "continue-on-error: true"])
def test_silent_pass_pattern_catches_the_known_forms(bad):
    assert _SILENT.search(bad)


def test_ci_comment_stripper_ignores_comments(monkeypatch):
    monkeypatch.setattr(__name__ + "._read", lambda rel: "      - name: x\n        run: |\n          # a || true\n          pip-audit -r f\n")
    (_, body), = _ci_steps()
    assert "|| true" not in body and "pip-audit -r f" in body


def test_uvicorn_single_worker_and_forwarded_ips_in_image():
    d = _read("api/Dockerfile")
    assert "FORWARDED_ALLOW_IPS=127.0.0.1" in d
    assert '"--workers", "1"' in d


# ── Follow-ups từ verify PR #45 ───────────────────────────────────
def test_forwarded_allow_ips_reaches_container():  # F-1
    assert "FORWARDED_ALLOW_IPS=${FORWARDED_ALLOW_IPS:-127.0.0.1}" in _read("docker-compose.yml")


def test_defusedxml_in_lock():  # F-2: PR #43 phải bỏ dòng `defusedxml>=` thô trong requirements.txt
    assert "defusedxml" in _read("api/requirements.in")
    assert "defusedxml" in {n for n, _, _ in _lock_entries("api/requirements.txt")}
    assert "defusedxml" in {n for n, _, _ in _lock_entries("requirements-dev.txt")}


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root bỏ qua quyền ghi")
def test_entrypoint_detects_root_owned_db_file(tmp_path):  # F-3
    db = tmp_path / "db"
    db.mkdir()
    f = db / "vulnguard.db"
    f.write_text("x")
    f.chmod(stat.S_IRUSR)  # như file thuộc root còn lại sau khi nâng cấp
    try:
        r = _run_entrypoint(tmp_path)
    finally:
        f.chmod(stat.S_IRUSR | stat.S_IWUSR)
    assert r.returncode == 1 and "chown -R 10001:10001 storage" in r.stderr


def test_entrypoint_derives_storage_from_database_url(tmp_path):  # F-3
    (tmp_path / "db").mkdir()
    env = dict(os.environ, DATABASE_URL=f"sqlite:///{tmp_path}/db/vulnguard.db")
    env.pop("VULNGUARD_STORAGE_DIR", None)
    r = subprocess.run(["sh", str(ROOT / "api/docker-entrypoint.sh"), "echo", "ok"],
                       capture_output=True, text=True, env=env)
    assert r.returncode == 0 and "ok" in r.stdout


def test_native_installer_isolates_scanners():  # F-4
    sh = _read("install/install.sh")
    assert "--require-hashes -r \"$PROJECT_DIR/api/requirements.txt\"" in sh
    assert "docker/scanners/$tool.txt" in sh
    assert not re.search(r"pip\"? install[^\n]*\n?\s*semgrep", sh)
    assert "Re-install API packages" not in sh


def test_native_installer_pins_downloads():
    sh = _read("install/install.sh")
    code = [ln for ln in sh.splitlines() if not ln.lstrip().startswith(("#", "echo"))]
    assert not re.search(r"\|\s*(sh|bash)\b", "\n".join(code))
    assert not [ln for ln in code if "curl " in ln and "fetch_verified" not in ln and '"$1" -o "$3"' not in ln
                and "curl wget" not in ln]
    dockerfile = _read("api/Dockerfile")
    for tool in ("GITLEAKS", "HADOLINT", "GRYPE", "KATANA", "NUCLEI"):
        for arch in ("AMD64", "ARM64"):
            sha = re.search(rf"^ARG {tool}_SHA256_{arch}=([0-9a-f]{{64}})$", dockerfile, re.M).group(1)
            assert sha in sh, f"{tool} {arch}: sha256 lệch api/Dockerfile"
    version = re.search(r"^ARG GRYPE_VERSION=(\S+)$", dockerfile, re.M).group(1)
    assert f'GRYPE_VERSION="{version}"' in sh


@pytest.mark.skipif(not (shutil.which("sha256sum") and shutil.which("bash")), reason="cần bash + sha256sum")
def test_native_installer_fetch_verified(tmp_path):
    fn = re.search(r"^fetch_verified\(\) \{.*?^\}$", _read("install/install.sh"), re.M | re.S).group(0)
    src = tmp_path / "src"
    src.write_text("payload")
    good = hashlib.sha256(b"payload").hexdigest()
    for sha, ok in ((good, True), ("0" * 64, False)):
        out = tmp_path / ("good" if ok else "bad")
        r = subprocess.run(["bash", "-c", f'{fn}\nfetch_verified "$1" "$2" "$3"', "_",
                            src.as_uri(), sha, str(out)], capture_output=True, text=True)
        assert (r.returncode == 0) is ok, r.stderr
        assert out.exists() is ok


# ── W4-2 (#178.1): scripts/setup.py chỉ cài bản tải đã pin + đúng sha256 ─────
def _dockerfile_arg(name):
    return re.search(rf"^ARG {name}=(\S+)$", _read("api/Dockerfile"), re.M).group(1)


@pytest.fixture()
def installer(monkeypatch, tmp_path):
    """Nạp riêng scripts/setup.py (module chdir lúc import) với bin_dir tạm."""
    monkeypatch.chdir(ROOT)
    spec = importlib.util.spec_from_file_location("_vg_setup_under_test", ROOT / "scripts" / "setup.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    bins = tmp_path / "prefix" / "bin"
    bins.mkdir(parents=True)
    monkeypatch.setattr(mod, "bin_dir", lambda: bins)
    mod.test_bin = bins
    return mod


def _pin(mod, monkeypatch, tool, archive: Path, sha=None):
    sha = sha or hashlib.sha256(archive.read_bytes()).hexdigest()
    monkeypatch.setitem(mod._PINNED, (tool, mod.OSKEY, mod.ARCH), (archive.as_uri(), sha))


def _tar_gz(path: Path, members):
    """members: [(tên, bytes | None)] — None = symlink."""
    with tarfile.open(path, "w:gz") as t:
        for name, data in members:
            info = tarfile.TarInfo(name)
            if data is None:
                info.type, info.linkname = tarfile.SYMTYPE, "elsewhere"
                t.addfile(info)
            else:
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
    return path


def _zip(path: Path, members):
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members:
            info = zipfile.ZipInfo(name)
            info.external_attr = 0o100755 << 16
            z.writestr(info, data)
    return path


def test_setup_py_runs_no_remote_scripts():
    src = _read("scripts/setup.py")
    assert not re.search(r"\|\s*(sh|bash)\b", src)
    assert "install.sh" not in src
    strings = [n.value for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    assert not [s for s in strings if re.search(r"\b(curl|wget)\b", s)]


def test_setup_py_downloads_only_through_fetch_verified():
    tree = ast.parse(_read("scripts/setup.py"))
    fetchers = ("urlopen", "urlretrieve")

    def calls(node):
        return [n for n in ast.walk(node) if isinstance(n, ast.Call)
                and getattr(n.func, "attr", getattr(n.func, "id", None)) in fetchers]

    guarded = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "fetch_verified")
    assert calls(guarded) and len(calls(tree)) == len(calls(guarded))


def test_setup_py_pin_table_is_well_formed(installer):
    tools = {t for t, _, _ in installer._PINNED}
    assert tools == {"trivy", "grype", "katana", "nuclei", "ffuf", "sonar-scanner"}
    for tool in tools:
        for os_name in ("linux", "darwin"):
            for arch in ("amd64", "arm64"):
                assert (tool, os_name, arch) in installer._PINNED
        assert tool in installer._MANUAL
    for url, sha in installer._PINNED.values():
        assert url.startswith("https://") and re.fullmatch(r"[0-9a-f]{64}", sha), url
    assert len({sha for _, sha in installer._PINNED.values()}) == len(installer._PINNED)


@pytest.mark.parametrize("tool,prefix,version_arg", [
    ("trivy", "TRIVY", "TRIVY_VERSION"), ("grype", "GRYPE", "GRYPE_VERSION"),
    ("katana", "KATANA", "KATANA_VERSION"), ("nuclei", "NUCLEI", "NUCLEI_VERSION"),
    ("ffuf", "FFUF", "FFUF_VERSION"), ("sonar-scanner", "SONAR", "SONAR_SCANNER_VERSION"),
])
def test_setup_py_linux_pins_match_dockerfile(installer, tool, prefix, version_arg):
    block = next(b for b in _dockerfile_run_blocks() if f"{prefix}_SHA256_AMD64" in b)
    template = re.search(r'curl -fsSL "(https://[^"]+)"', block).group(1)
    arch_names = re.search(r"then \w+=(\w+); SUM=.*?else \w+=(\w+); SUM=", block)
    for arch, arch_name in (("arm64", arch_names.group(1)), ("amd64", arch_names.group(2))):
        url, sha = installer._PINNED[(tool, "linux", arch)]
        assert sha == _dockerfile_arg(f"{prefix}_SHA256_{arch.upper()}")
        expected = template.replace("${%s}" % version_arg, _dockerfile_arg(version_arg))
        assert url == re.sub(r"\$\{(A|SC_ARCH)\}", arch_name, expected)


def test_setup_py_seclists_matches_dockerfile_tag(installer):
    assert installer.SECLISTS_TAG == _dockerfile_arg("SECLISTS_TAG")
    assert re.fullmatch(r"[0-9a-f]{40}", installer.SECLISTS_COMMIT)


@pytest.mark.parametrize("pack,suffix", [(_tar_gz, ".tar.gz"), (_zip, ".zip")])
def test_setup_py_installs_when_sha_matches(installer, monkeypatch, tmp_path, pack, suffix):
    name = "grype" + installer.EXE
    arc = pack(tmp_path / f"a{suffix}", [(name, b"binary")])
    _pin(installer, monkeypatch, "grype", arc)
    assert installer.download_bin("grype") is True
    dest = installer.test_bin / name
    assert dest.read_bytes() == b"binary"
    assert installer.IS_WIN or os.access(dest, os.X_OK)


def test_setup_py_refuses_wrong_sha(installer, monkeypatch, tmp_path, capsys):
    arc = _tar_gz(tmp_path / "a.tar.gz", [("grype", b"binary")])
    _pin(installer, monkeypatch, "grype", arc, sha="0" * 64)
    out = tmp_path / "fetched"
    assert installer.fetch_verified(arc.as_uri(), "0" * 64, out) is False
    assert not out.exists()
    assert installer.download_bin("grype") is False
    assert not list(installer.test_bin.iterdir())
    assert "sha256" in capsys.readouterr().out


def test_setup_py_failed_download_leaves_nothing(installer, tmp_path):
    out = tmp_path / "fetched"
    assert installer.fetch_verified((tmp_path / "missing").as_uri(), "0" * 64, out) is False
    assert not out.exists()


@pytest.mark.parametrize("pack,suffix", [(_tar_gz, ".tar.gz"), (_zip, ".zip")])
@pytest.mark.parametrize("bad", ["../x", "/abs/x"])
def test_setup_py_refuses_unsafe_archive_paths(installer, monkeypatch, tmp_path, pack, suffix, bad):
    arc = pack(tmp_path / f"a{suffix}", [("grype" + installer.EXE, b"binary"), (bad, b"extra")])
    _pin(installer, monkeypatch, "grype", arc)
    assert installer.download_bin("grype") is False
    assert not list(installer.test_bin.iterdir())


def test_setup_py_refuses_non_regular_tar_member(installer, monkeypatch, tmp_path):
    arc = _tar_gz(tmp_path / "a.tar.gz", [("grype", None)])
    _pin(installer, monkeypatch, "grype", arc)
    assert installer.download_bin("grype") is False
    assert not list(installer.test_bin.iterdir())


def test_setup_py_unpinned_platform_installs_nothing(installer, monkeypatch, capsys):
    monkeypatch.setattr(installer, "ARCH", "riscv64")
    monkeypatch.setattr(installer.urllib.request, "urlopen",
                        lambda *a, **k: pytest.fail("không được tải khi không có bản pin"))
    for tool in ("trivy", "grype", "katana", "nuclei", "ffuf"):
        assert installer.download_bin(tool) is False
    assert installer._install_sonar_scanner() is False
    out = capsys.readouterr().out
    assert "riscv64" in out and installer._MANUAL["trivy"] in out
    assert not list(installer.test_bin.iterdir())


@pytest.mark.parametrize("group,tool", [("sca", "trivy"), ("container", "grype")])
@pytest.mark.parametrize("packaged", [True, False])
def test_setup_py_package_manager_first_then_pinned(installer, monkeypatch, group, tool, packaged):
    seen = []
    monkeypatch.setattr(installer, "pip_install", lambda *p: True)
    monkeypatch.setattr(installer, "has", lambda t: False)
    monkeypatch.setattr(installer, "sys_install", lambda t: seen.append(("pkg", t)) or packaged)
    monkeypatch.setattr(installer, "download_bin", lambda t: seen.append(("pinned", t)) or True)
    installer.install_group(group)
    assert seen == [("pkg", tool)] + ([] if packaged else [("pinned", tool)])


def test_setup_py_ollama_is_manual(installer, monkeypatch, capsys):
    monkeypatch.setattr(installer, "IS_WIN", False)
    monkeypatch.setattr(installer, "IS_MAC", False)
    monkeypatch.setattr(installer, "has", lambda t: False)
    monkeypatch.setattr(installer.subprocess, "run", lambda *a, **k: pytest.fail("không chạy lệnh nào"))
    installer.install_group("ai")
    assert "ollama.com/download" in capsys.readouterr().out


@pytest.mark.skipif(os.name == "nt", reason="symlink + quyền thực thi kiểu POSIX")
@pytest.mark.parametrize("good_sha", [True, False])
def test_setup_py_sonar_scanner_is_verified(installer, monkeypatch, tmp_path, good_sha):
    platform_tag = "linux-x64"
    inner = f"sonar-scanner-{installer._SONAR_V}-{platform_tag}"
    arc = _zip(tmp_path / "s.zip", [(f"{inner}/bin/sonar-scanner", b"#!/bin/sh\n"), (f"{inner}/jre/bin/java", b"j")])
    # tên thư mục trong archive suy ra từ URL đã pin → giữ đúng dạng URL
    monkeypatch.setattr(installer, "_SONAR", (tmp_path / "sonar-scanner-cli-").as_uri())
    url = f"{installer._SONAR}{platform_tag}.zip"
    arc.rename(tmp_path / url.rsplit("/", 1)[1])
    real = hashlib.sha256((tmp_path / url.rsplit("/", 1)[1]).read_bytes()).hexdigest()
    monkeypatch.setitem(installer._PINNED, ("sonar-scanner", installer.OSKEY, installer.ARCH),
                        (url, real if good_sha else "0" * 64))
    assert installer._install_sonar_scanner() is good_sha
    root = installer.test_bin.parent / "sonar-scanner"
    if good_sha:
        assert (installer.test_bin / "sonar-scanner").is_symlink()
        assert os.access(root / inner / "jre" / "bin" / "java", os.X_OK)
    else:
        assert not root.exists() and not list(installer.test_bin.iterdir())


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="chỉ Linux/macOS")
@pytest.mark.parametrize("match", [True, False])
def test_setup_py_seclists_checks_commit_before_copy(installer, monkeypatch, tmp_path, match):
    commands = []
    monkeypatch.setattr(installer.Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setattr(installer, "run", lambda cmd, **k: commands.append(cmd) or True)
    head = installer.SECLISTS_COMMIT if match else "0" * 40
    monkeypatch.setattr(installer.subprocess, "run",
                        lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, stdout=head + "\n"))
    assert installer._install_seclists() is match
    assert commands[0][:2] == ["git", "clone"] and "sudo" not in commands[0]
    assert any("cp" in c for c in commands) is match


# ── #191: hint/tài liệu, pip có hash, nuclei-templates pin ─────────────────
_SCANNER_TOOLS = ["semgrep", "bandit", "checkov", "pip-audit"]
_INSTALLERS = ["scripts/setup.py", "install/install.sh", "api/Dockerfile", "docker/pentest-runner/Dockerfile",
               "docker/pentest-egress/Dockerfile", "services/pentest_runner/Dockerfile"]


def _tracked_files():
    r = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True)
    if r.returncode != 0:
        pytest.skip("cần git checkout")
    return [p for p in r.stdout.decode().split("\0") if p]


def _logical_lines(rel):
    """Dòng lệnh đã nối phần tiếp nối `\\`, bỏ comment và dòng chỉ in thông báo."""
    text = "\n".join(_code_lines(rel)).replace("\\\n", " ")
    return [ln for ln in text.splitlines() if not ln.strip().startswith(("echo ", "run:  #"))]


def test_no_download_piped_to_shell_anywhere():
    pattern = re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba)?sh\b")
    hits = []
    for rel in _tracked_files():
        # Chuỗi tấn công trong test/eval và lịch sử trong CHANGELOG không phải hướng dẫn cài đặt.
        if rel == "CHANGELOG.md" or rel.startswith(("tests/", "eval/", "web/vendor/")):
            continue
        try:
            text = (ROOT / rel).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        hits += [f"{rel}:{i}: {ln.strip()[:120]}" for i, ln in enumerate(text.splitlines(), 1) if pattern.search(ln)]
    assert not hits, "\n".join(hits)


_PIP_INSTALL = re.compile(r"\bpip3?\"?\s+install\b([^|&;]*)")


def _pip_args_are_pinned(args):
    if "--require-hashes" in args:
        return True
    packages = [a.strip("\"'") for a in args.split() if not a.startswith(("-", ">", "2>"))]
    return bool(packages) and all("==" in p for p in packages)


@pytest.mark.parametrize("rel", _INSTALLERS + [".github/workflows/security.yml"])
def test_every_pip_install_is_hashed_or_pinned(rel):
    if rel == "scripts/setup.py":   # argv dạng list, và chuỗi hướng dẫn trong thông báo
        calls = [ast.unparse(n) for n in ast.walk(ast.parse(_read(rel))) if isinstance(n, ast.List)
                 and {"pip", "install"} <= {e.value for e in n.elts if isinstance(e, ast.Constant)}]
        assert calls and all("--require-hashes" in c for c in calls), calls
        return
    pips = [args for ln in _logical_lines(rel) for args in _PIP_INSTALL.findall(ln)]
    assert not [args for args in pips if not _pip_args_are_pinned(args)], pips


@pytest.mark.parametrize("rel", _INSTALLERS + ["run.sh", "setup.sh", "setup.ps1", "run.ps1"])
def test_no_template_auto_update_in_installers(rel):
    assert "-update-templates" not in "\n".join(_code_lines(rel))


def test_runtime_nuclei_never_self_updates():
    from scanner.crawler.nuclei_runner import build_command
    assert "-duc" in build_command("t.txt", ["high"], [], False, 10)


def test_nuclei_templates_pin_is_the_same_everywhere(installer):
    for name in ("VERSION", "COMMIT", "SHA256"):
        assert getattr(installer, f"NUCLEI_TEMPLATES_{name}") == _dockerfile_arg(f"NUCLEI_TEMPLATES_{name}")
    assert re.fullmatch(r"[0-9a-f]{40}", installer.NUCLEI_TEMPLATES_COMMIT)
    assert re.fullmatch(r"[0-9a-f]{64}", installer.NUCLEI_TEMPLATES_SHA256)
    assert installer.NUCLEI_TEMPLATES_COMMIT == re.search(
        r"^ARG NUCLEI_TEMPLATES_COMMIT=(\S+)$", _read("docker/pentest-runner/Dockerfile"), re.M).group(1)
    assert installer.NUCLEI_TEMPLATES_URL.endswith(f"/archive/{installer.NUCLEI_TEMPLATES_COMMIT}.tar.gz")
    assert "scripts/setup.py\" --nuclei-templates" in _read("install/install.sh")


def _templates_archive(installer, monkeypatch, tmp_path, extra=(), sha=None):
    root = f"nuclei-templates-{installer.NUCLEI_TEMPLATES_COMMIT}"
    arc = _tar_gz(tmp_path / "t.tgz", [(f"{root}/.nuclei-ignore", b"tags: [dos]\n"),
                                       (f"{root}/.github/x.yml", b"ci"),
                                       (f"{root}/http/a.yaml", b"id: a"), *extra])
    monkeypatch.setattr(installer, "NUCLEI_TEMPLATES_URL", arc.as_uri())
    monkeypatch.setattr(installer, "NUCLEI_TEMPLATES_SHA256", sha or hashlib.sha256(arc.read_bytes()).hexdigest())
    monkeypatch.setenv("NUCLEI_CONFIG_DIR", str(tmp_path / "config"))
    return tmp_path / "home" / "nuclei-templates"


def test_nuclei_templates_installed_with_ignore_list(installer, monkeypatch, tmp_path):
    dest = _templates_archive(installer, monkeypatch, tmp_path)
    assert installer.install_nuclei_templates(dest) is True
    assert (dest / "http" / "a.yaml").read_bytes() == b"id: a"
    assert not (dest / ".github").exists()
    # nuclei đọc danh sách loại trừ (dos, fuzz…) từ thư mục cấu hình
    assert (tmp_path / "config" / ".nuclei-ignore").read_bytes() == b"tags: [dos]\n"
    assert (dest / ".vulnguard-pin").read_text().strip() == installer.NUCLEI_TEMPLATES_COMMIT
    assert [p.name for p in dest.parent.iterdir()] == ["nuclei-templates"]
    monkeypatch.setattr(installer, "fetch_verified", lambda *a: pytest.fail("đã đúng bản pin thì không tải lại"))
    assert installer.install_nuclei_templates(dest) is True


def test_nuclei_templates_wrong_sha_installs_nothing(installer, monkeypatch, tmp_path):
    dest = _templates_archive(installer, monkeypatch, tmp_path, sha="0" * 64)
    assert installer.install_nuclei_templates(dest) is False
    assert not dest.exists() and not (tmp_path / "config").exists()


@pytest.mark.parametrize("bad", [("root/../../escape", b"x"), ("root/link", None)])
def test_nuclei_templates_unsafe_member_installs_nothing(installer, monkeypatch, tmp_path, bad):
    dest = _templates_archive(installer, monkeypatch, tmp_path, extra=[bad])
    assert installer.install_nuclei_templates(dest) is False
    assert not dest.exists()


def test_nuclei_templates_keeps_user_directory_and_upgrades_own(installer, monkeypatch, tmp_path, capsys):
    dest = _templates_archive(installer, monkeypatch, tmp_path)
    dest.mkdir(parents=True)
    (dest / "mine.yaml").write_text("x")
    assert installer.install_nuclei_templates(dest) is False
    assert [p.name for p in dest.iterdir()] == ["mine.yaml"]
    (dest / ".vulnguard-pin").write_text("older-commit\n")
    assert installer.install_nuclei_templates(dest) is True
    assert not (dest / "mine.yaml").exists() and (dest / "http" / "a.yaml").is_file()


@pytest.mark.parametrize("tool", _SCANNER_TOOLS)
def test_native_tool_lock_is_hashed_and_matches_image_lock(tool):
    native = {n: (v, h) for n, v, h in _lock_entries(f"scripts/tool-requirements-{tool}.txt")}
    image = {n: v for n, v, _ in _lock_entries(f"docker/scanners/{tool}.txt")}
    assert all(h for _, h in native.values())
    assert native[tool][0] == image[tool]
    extra = set(native) - set(image)   # chỉ được thêm gói theo nền tảng (lock universal)
    # typing-extensions: the 3.13 image lock omits it, the native floor (3.11/3.12) still needs it (marker < 3.13)
    assert extra <= {"colorama", "pywin32", "typing-extensions"}, extra


def test_sqlmap_and_ci_tool_locks_are_hashed():
    for rel in ("scripts/tool-requirements-sqlmap.txt", "requirements-security.txt"):
        entries = _lock_entries(rel)
        assert entries and all(h for _, _, h in entries), rel
    assert {"bandit", "semgrep", "pip-audit"} <= {n for n, _, _ in _lock_entries("requirements-security.txt")}


@pytest.mark.skipif(os.name == "nt", reason="symlink kiểu POSIX")
@pytest.mark.parametrize("tool", _SCANNER_TOOLS)
def test_setup_py_pip_install_uses_hashed_lock_in_own_venv(installer, monkeypatch, tmp_path, tool):
    seen = []

    def fake_run(cmd, **kw):
        seen.append(cmd)
        if cmd[1:3] == ["-m", "venv"]:
            bindir = Path(cmd[3]) / "bin"
            bindir.mkdir(parents=True)
            (bindir / "python").write_text("")
            (bindir / tool).write_text("")
        return True

    (tmp_path / ".venv" / "bin").mkdir(parents=True)
    (tmp_path / ".venv" / "bin" / tool).write_text("bản pip cũ")
    monkeypatch.setattr(installer, "ROOT", tmp_path)
    monkeypatch.setattr(installer, "IS_WIN", False)
    monkeypatch.setattr(installer, "run", fake_run)
    assert installer.pip_install(tool) is True
    pip = seen[-1]
    assert pip[0] == str(tmp_path / ".venv" / "tools" / tool / "bin" / "python")
    assert "--require-hashes" in pip and pip[-1] == str(tmp_path / "scripts" / f"tool-requirements-{tool}.txt")
    assert (tmp_path / ".venv" / "bin" / tool).resolve() == (tmp_path / ".venv" / "tools" / tool / "bin" / tool).resolve()


def test_settings_install_hints_have_no_remote_script():
    src = _read("api/routes/settings.py")
    assert "install.sh" not in src
    assert "ollama.com/install.sh" not in _read("install/install.sh")
    assert "ollama.com/install.sh" not in _read("docs/wiki/Installation.md")


def test_security_workflow_tools_are_verified():
    wf = _read(".github/workflows/security.yml")
    assert "name: SAST / SCA / Secrets self-scan" in wf   # required check
    assert "--require-hashes -r requirements-security.txt" in wf
    assert f'TRIVY_VERSION: "{_dockerfile_arg("TRIVY_VERSION")}"' in wf
    assert f"TRIVY_SHA256: {_dockerfile_arg('TRIVY_SHA256_AMD64')}" in wf
    assert re.search(r"GITLEAKS_SHA256: [0-9a-f]{64}$", wf, re.M)
    assert wf.count("sha256sum -c") == 2
    assert wf.index("sha256sum -c") < wf.index("sudo install")


# ── W6 PR-A (#211): kb-build / pentest-bench chỉ cài dep đã pin hash ────────
_KB_WF = ".github/workflows/kb-build.yml"
_BENCH_WF = ".github/workflows/pentest-bench.yml"


def _workflow_pip_installs(rel):
    return [m.group(1) for ln in _logical_lines(rel) for m in _PIP_INSTALL.finditer(ln)]


def test_kb_build_pip_installs_are_hash_locked():
    pips = _workflow_pip_installs(_KB_WF)
    assert len(pips) == 2, pips  # build + sign
    for args in pips:
        assert "--require-hashes" in args and "--only-binary :all:" in args, args
        assert re.search(r"-r \.github/kb-[\w-]*requirements\.txt\s*$", args), args
    assert "--upgrade pip" not in "\n".join(_code_lines(_KB_WF))


@pytest.mark.parametrize("rel", [_KB_WF, _BENCH_WF])
def test_workflow_actions_are_sha_pinned(rel):
    uses = re.findall(r"^\s*(?:-\s*)?uses:\s*(\S+)", _read(rel), re.M)
    assert uses
    assert all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in uses), uses


def test_kb_build_keeps_signing_boundary():
    yaml = pytest.importorskip("yaml")
    wf = yaml.safe_load(_read(_KB_WF))
    on, jobs = wf[True], wf["jobs"]  # YAML 1.1 đọc khóa `on` thành True
    assert set(on) == {"schedule", "workflow_dispatch"}
    assert [c["cron"] for c in on["schedule"]] == ["17 14 * * *"]
    assert wf["permissions"] == {} and set(jobs) == {"build", "sign"}
    assert jobs["build"]["permissions"] == {"contents": "read"}
    assert "environment" not in jobs["build"] and jobs["sign"]["environment"] == "kb-signing"
    holders = [(name, step.get("name")) for name, job in jobs.items() for step in job["steps"]
               if "KB_SIGNING_KEY" in step.get("env", {})]
    assert holders == [("sign", "Sign manifest (Ed25519)")]
    assert yaml.safe_dump(wf).count("secrets.") == 1


def test_kb_build_lock_is_hashed_and_matches_repo_httpx_pin():
    entries = _lock_entries(".github/kb-build-requirements.txt")
    assert entries and all(h for _, _, h in entries), entries
    pinned = {n: v for n, v, _ in entries}
    assert _read(".github/kb-build-requirements.in").split() == [f"httpx=={pinned['httpx']}"]
    for lock in ("api/requirements.txt", "requirements-dev.txt"):
        assert {n: v for n, v, _ in _lock_entries(lock)}["httpx"] == pinned["httpx"], lock


def test_pentest_bench_pip_installs_require_hashes():
    pips = _workflow_pip_installs(_BENCH_WF)
    assert len(pips) == 3 and all("--require-hashes" in a for a in pips), pips
    assert "--upgrade pip" not in "\n".join(_code_lines(_BENCH_WF))
    entries = _lock_entries(".github/bench-compare-requirements.txt")
    assert entries and all(h for _, _, h in entries), entries
    dev = {n: v for n, v, _ in _lock_entries("requirements-dev.txt")}
    assert {n: v for n, v, _ in entries} == {"pyyaml": dev["pyyaml"]}


# ── W7 PR-5: lock không lộ đường dẫn máy, không cập nhật trôi phiên bản ─────
def _lock_files():
    return [p for p in _tracked_files()
            if re.search(r"(^|/|-)requirements[^/]*\.(txt|in)$|^docker/scanners/.*\.(txt|in)$", p)]


def test_lock_files_have_no_local_paths():
    files = _lock_files()
    assert {"scripts/tool-requirements-semgrep.txt", ".github/kb-sign-requirements.txt"} <= set(files)
    hits = [f"{rel}: {ln.strip()[:100]}" for rel in files for ln in _read(rel).splitlines()
            if re.search(r"/(tmp|private|Users|home|var/folders)/|[A-Za-z]:\\|-[cr] +/", ln)]
    assert not hits, "\n".join(hits[:20])


@pytest.mark.parametrize("tool", _SCANNER_TOOLS)
def test_native_tool_lock_is_constrained_by_image_lock(tool):
    header = _read(f"scripts/tool-requirements-{tool}.txt").splitlines()[1]
    assert f"-c docker/scanners/{tool}.txt docker/scanners/{tool}.in" in header, header
    native = {n: v for n, v, _ in _lock_entries(f"scripts/tool-requirements-{tool}.txt")}
    image = {n: v for n, v, _ in _lock_entries(f"docker/scanners/{tool}.txt")}
    assert {n: native.get(n) for n in image} == image


@pytest.mark.parametrize("rel", _INSTALLERS + ["run.sh", "setup.sh", "run_demo.sh", "coworker_host/run.sh"])
def test_installers_do_not_upgrade_pip(rel):
    assert not re.search(r"install\b[^\n]*(--upgrade|-U)\s+pip\b", "\n".join(_code_lines(rel)))


def test_docs_do_not_suggest_template_self_update():
    docs = [p for p in _tracked_files() if p.endswith(".md") and p != "CHANGELOG.md"]
    assert {"docs/wiki/Troubleshooting.md", "docs/wiki/Web-Scanning.md"} <= set(docs)
    assert not [p for p in docs if "-update-templates" in _read(p)]


def test_dependabot_has_no_pip_entry_for_relocked_locks():
    yaml = pytest.importorskip("yaml")
    import importlib.util
    spec = importlib.util.spec_from_file_location("relock", os.path.join(ROOT, "scripts", "relock.py"))
    relock = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(relock)
    # "/" is included: the root .in files include api/ through `-r`.
    managed = {"/" + os.path.dirname(rel) if os.path.dirname(rel) else "/" for rel, _ in relock.discover()} | {"/"}
    updates = yaml.safe_load(_read(".github/dependabot.yml"))["updates"]
    pip = [u["directory"] for u in updates if u["package-ecosystem"] == "pip"]
    assert not set(pip) & managed, f"{pip}: pip locks are recompiled by .github/workflows/relock.yml"


def test_relock_audit_lists_upstream_pinned_packages():
    import importlib.util
    spec = importlib.util.spec_from_file_location("relock_audit", os.path.join(ROOT, "scripts", "relock_audit.py"))
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    assert {"importlib-metadata", "opentelemetry-*", "boto3", "botocore"} <= set(audit.IGNORED)


def test_dockerfile_smoke_scans_with_semgrep_not_only_version():
    code = "\n".join(_code_lines("api/Dockerfile"))
    assert "docker/scanners/smoke/" in code and "selftest --only semgrep" in code
    assert (ROOT / "docker/scanners/smoke/smoke.py").is_file()


# ── #258 / #211: scanner probe, image smoke, template layer, sqlmap audit ───────────────────
def _load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("pat", ["SEMGREP_FORBIDDEN", "SEMGREP_REGISTRY_FORBIDDEN"])
def test_probe_regex_matches_the_counted_suffix(pat):
    rx = getattr(_load("scripts/scanner_reachability/check.py", "reach_check_a"), pat)
    for line in ("semgrep/x.py:extract", "semgrep/x.py:extract x3", "a.py:from_header x12", "mcp/server.py"):
        assert rx.search(line), line
    for line in ("semgrep/x.py:extractor", "semgrep/x.py:extract x", "semgrep/x.py:extract x3 more"):
        assert not rx.search(line), line


def test_nuclei_templates_layer_precedes_source_copy():
    d = "\n".join(_code_lines("api/Dockerfile"))
    useradd, tmpl, copy_api = d.index("useradd"), d.index("nuclei-templates/archive"), d.index("COPY api/ ./api/")
    assert useradd < tmpl < copy_api
    assert "sha256sum -c" in d[tmpl - 400:tmpl + 400] and "NUCLEI_TEMPLATES_SHA256" in d


def test_image_smoke_uses_selftest_offline_as_appuser():
    d = _read("api/Dockerfile")
    assert "RUN --network=none SEMGREP_ENABLE_VERSION_CHECK=0 python -m scanner.scanners.selftest --only semgrep" in d
    assert d.index("USER appuser") < d.index("selftest --only semgrep")
    assert "semgrep --config" not in "\n".join(_code_lines("api/Dockerfile"))


def test_selftest_only_semgrep_usage_and_failure_modes(tmp_path, monkeypatch):
    st = _load("scanner/scanners/selftest.py", "selftest_a")
    assert st.main(["x", "--only", "semgrep"]) == 2
    assert st.main(["x", "--only", "sempgrep", str(tmp_path)]) == 2
    assert st.main(["x", "--only"]) == 2
    assert st.main(["x", "--only", "semgrep", str(tmp_path / "missing")]) == 2

    import json

    import scanner.scanners.sast as sast

    class Out:
        rc, payload = 0, {"results": [{"check_id": "r", "path": "a.py", "start": {"line": 1},
                                       "end": {"line": 1}, "extra": {"message": "m", "severity": "ERROR",
                                                                   "lines": "x", "metadata": {}}}],
                          "errors": []}

    async def fake_run(cmd, *a, **k):
        return Out.rc, json.dumps(Out.payload), ""

    monkeypatch.setattr(sast, "run_command", fake_run)
    monkeypatch.setattr(sast, "_has_internet", lambda: False)
    assert st.main(["x", "--only", "semgrep", str(tmp_path)]) == 0
    assert sast.run_command is fake_run                                       # restored by the smoke
    Out.payload = dict(Out.payload, errors=[{"message": "x"}])
    assert st.main(["x", "--only", "semgrep", str(tmp_path)]) == 1          # exit 0 + errors
    Out.rc = 2
    assert st.main(["x", "--only", "semgrep", str(tmp_path)]) == 1          # exit >= 2 with results
    Out.rc, Out.payload = 0, {"results": [], "errors": []}
    assert st.main(["x", "--only", "semgrep", str(tmp_path)]) == 1          # 0 findings

    async def boom(cmd, *a, **k):
        raise RuntimeError("semgrep exploded")

    monkeypatch.setattr(sast, "run_command", boom)
    assert st.main(["x", "--only", "semgrep", str(tmp_path)]) == 1          # exception


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")
def test_selftest_only_semgrep_on_the_image_fixture():
    p = subprocess.run(["python", "-m", "scanner.scanners.selftest", "--only", "semgrep",
                        str(ROOT / "docker" / "scanners" / "smoke")],
                       cwd=ROOT, capture_output=True, text=True, timeout=300)
    assert p.returncode == 0, p.stdout + p.stderr


def test_scanner_lock_audit_covers_sqlmap():
    text = _read("scripts/audit_scanner_locks.py")
    assert '"sqlmap"' in text and "tool-requirements-sqlmap.txt" in text
    assert "sqlmap==" in _read("scripts/tool-requirements-sqlmap.txt")
    # still bumped by hand: the scheduled relock must keep skipping it
    assert "scripts/tool-requirements-sqlmap.txt" in _read("scripts/relock.py").split("SKIP", 1)[1].split("\n", 1)[0]
