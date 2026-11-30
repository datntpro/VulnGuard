"""scripts/build-installer.sh: sinh file .run tự giải nén + .tar.gz + sha256, header hợp lệ."""
import hashlib
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BUILD = ROOT / "scripts" / "build-installer.sh"

pytestmark = pytest.mark.skipif(
    shutil.which("git") is None or not (ROOT / ".git").exists(),
    reason="cần git repo để git archive nguồn",
)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("dist")
    env = {"OUTDIR": str(out), "VERSION": "9.9.9-test", "PATH": "/usr/bin:/bin"}
    r = subprocess.run(["bash", str(BUILD)], cwd=ROOT, env=env,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    run = out / "vulnguard-installer-9.9.9-test.run"
    tarball = out / "vulnguard-9.9.9-test.tar.gz"
    assert run.exists() and tarball.exists()
    return run, tarball


def _run(run, *args):
    return subprocess.run(["bash", str(run), *args], capture_output=True, text=True)


def test_run_is_executable_shell(built):
    run, _ = built
    assert run.stat().st_mode & 0o111, "phải có execute bit"
    assert run.read_bytes()[:11] == b"#!/usr/bin/", "phải mở đầu bằng shebang shell"


def test_help_and_check_succeed(built):
    run, _ = built
    assert _run(run, "--help").returncode == 0
    c = _run(run, "--check")
    assert c.returncode == 0 and "payload OK" in c.stdout, c.stderr


def test_list_contains_installer_payload(built):
    run, _ = built
    r = _run(run, "--list")
    assert r.returncode == 0, r.stderr
    entries = r.stdout.splitlines()
    assert "vulnguard/install/install.sh" in entries
    assert "vulnguard/api/requirements.txt" in entries
    assert "vulnguard/.env.native.example" in entries
    # nguồn nặng/không cần phải bị loại khỏi payload
    assert not [e for e in entries if e.startswith(("vulnguard/tests/", "vulnguard/eval/", "vulnguard/docs/"))]


def test_no_install_extract_only(built, tmp_path):
    run, _ = built
    prefix = tmp_path / "opt"
    r = _run(run, "--no-install", "--prefix", str(prefix))
    assert r.returncode == 0, r.stderr
    assert (prefix / "vulnguard" / "install" / "install.sh").is_file()
    assert (prefix / "vulnguard" / "VERSION").read_text().strip() == "9.9.9-test"


def test_sha256_files_match(built):
    run, tarball = built
    for art in (run, tarball):
        digest = hashlib.sha256(art.read_bytes()).hexdigest()
        recorded = (art.parent / (art.name + ".sha256")).read_text().split()[0]
        assert digest == recorded
