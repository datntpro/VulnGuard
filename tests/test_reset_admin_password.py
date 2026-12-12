"""Test lệnh CLI đặt lại mật khẩu ADMIN (scripts/reset_admin_password.py).

Dùng DB tạm của conftest (sqlite), mock getpass — không đụng DB thật, không nhập tay.
"""
import logging

import pytest

import scripts.reset_admin_password as rp
from api.auth_models import User, UserRole
from api.database import SessionLocal
from api.security import verify_password
from tests._authutil import PASSWORD, make_user

NEW = "Reset-pass-2026"


def _row(email):
    db = SessionLocal()
    try:
        u = db.query(User).filter(User.email == email).first()
        if u is not None:
            db.expunge(u)
        return u
    finally:
        db.close()


@pytest.fixture(autouse=True)
def _tty(monkeypatch):
    """Mặc định coi stdin là TTY (test riêng cho non-TTY ghi đè lại)."""
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)


def _mock_getpass(monkeypatch, *values):
    """getpass.getpass trả lần lượt các giá trị truyền vào."""
    seq = iter(values)
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: next(seq))


def test_reset_success_changes_hash_and_clears_must_change(monkeypatch):
    email, _ = make_user(must_change_password=True)
    before = _row(email)
    _mock_getpass(monkeypatch, NEW, NEW)
    rp.main(["--email", email])
    after = _row(email)
    assert after.password_hash != before.password_hash
    assert verify_password(NEW, after.password_hash)
    assert after.must_change_password is False
    assert after.token_version == (before.token_version or 0) + 1


def test_reset_unknown_email_rejected_and_nothing_written(monkeypatch):
    _mock_getpass(monkeypatch, NEW, NEW)
    with pytest.raises(SystemExit) as ei:
        rp.main(["--email", "no-such-admin@t.local"])
    assert ei.value.code == 1
    assert _row("no-such-admin@t.local") is None


def test_reset_non_admin_rejected(monkeypatch):
    email, _ = make_user(role=UserRole.ANALYST, must_change_password=False)
    before = _row(email)
    _mock_getpass(monkeypatch, NEW, NEW)
    with pytest.raises(SystemExit) as ei:
        rp.main(["--email", email])
    assert ei.value.code == 1
    after = _row(email)
    assert after.password_hash == before.password_hash  # không đổi gì
    assert verify_password(PASSWORD, after.password_hash)


def test_reset_weak_password_rejected(monkeypatch):
    email, _ = make_user()
    before = _row(email)
    _mock_getpass(monkeypatch, "aaaaaaaaaa", "aaaaaaaaaa")
    with pytest.raises(SystemExit) as ei:
        rp.main(["--email", email])
    assert ei.value.code == 1
    assert _row(email).password_hash == before.password_hash


def test_reset_confirm_mismatch_rejected(monkeypatch):
    email, _ = make_user()
    before = _row(email)
    _mock_getpass(monkeypatch, NEW, NEW + "x")
    with pytest.raises(SystemExit) as ei:
        rp.main(["--email", email])
    assert ei.value.code == 1
    assert _row(email).password_hash == before.password_hash


def test_core_rejects_non_admin_without_touching_password(monkeypatch):
    """Hàm lõi: non-admin raise ResetError, không ghi DB."""
    email, _ = make_user(role=UserRole.VIEWER)
    before = _row(email)
    with pytest.raises(rp.ResetError):
        rp.reset_admin_password(email, NEW)
    assert _row(email).password_hash == before.password_hash


def test_disabled_admin_rejected(monkeypatch, capsys):
    email, _ = make_user(is_active=False)
    before = _row(email)
    _mock_getpass(monkeypatch, NEW, NEW)
    with pytest.raises(SystemExit) as ei:
        rp.main(["--email", email])
    assert ei.value.code == 1
    assert "vô hiệu hoá" in capsys.readouterr().out
    after = _row(email)
    assert after.password_hash == before.password_hash and after.is_active is False


def test_disabled_admin_reactivate(monkeypatch):
    email, _ = make_user(is_active=False)
    _mock_getpass(monkeypatch, NEW, NEW)
    rp.main(["--email", email, "--reactivate"])
    after = _row(email)
    assert after.is_active is True and verify_password(NEW, after.password_hash)


def test_same_password_rejected(monkeypatch):
    email, _ = make_user()
    before = _row(email)
    _mock_getpass(monkeypatch, PASSWORD, PASSWORD)
    with pytest.raises(SystemExit) as ei:
        rp.main(["--email", email])
    assert ei.value.code == 1
    assert _row(email).password_hash == before.password_hash


def test_non_tty_refused(monkeypatch, capsys):
    email, _ = make_user()
    before = _row(email)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    _mock_getpass(monkeypatch, NEW, NEW)
    with pytest.raises(SystemExit) as ei:
        rp.main(["--email", email])
    assert ei.value.code == 1
    assert "TTY" in capsys.readouterr().out
    assert _row(email).password_hash == before.password_hash


def test_password_stdin_works_without_tty(monkeypatch):
    import io
    email, _ = make_user()
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    monkeypatch.setattr("sys.stdin", io.StringIO(NEW + "\n"))
    rp.main(["--email", email, "--password-stdin"])
    assert verify_password(NEW, _row(email).password_hash)


@pytest.mark.parametrize("exc", [EOFError, KeyboardInterrupt])
def test_eof_and_interrupt_cancel(monkeypatch, exc):
    email, _ = make_user()
    before = _row(email)

    def boom(*a, **k):
        raise exc()
    monkeypatch.setattr("getpass.getpass", boom)
    with pytest.raises(SystemExit) as ei:
        rp.main(["--email", email])
    assert ei.value.code == 1
    assert _row(email).password_hash == before.password_hash


def test_old_token_rejected_after_reset(monkeypatch):
    from tests._authutil import bearer, login, new_client
    email, _ = make_user()
    c = new_client()
    tok = login(c, email)
    assert c.get("/api/auth/me", headers=bearer(tok)).status_code == 200
    _mock_getpass(monkeypatch, NEW, NEW)
    rp.main(["--email", email])
    assert c.get("/api/auth/me", headers=bearer(tok)).status_code == 401


def test_audit_event_for_outcomes_has_no_secrets(monkeypatch, caplog, capsys):
    ok_email, _ = make_user()
    dis_email, _ = make_user(is_active=False)
    viewer_email, _ = make_user(role=UserRole.VIEWER)
    caplog.set_level(logging.INFO, logger="vulnguard.audit")
    cases = [(ok_email, NEW, NEW), (dis_email, NEW, NEW), (viewer_email, NEW, NEW),
             ("ghost@t.local", NEW, NEW), (ok_email, "aaaaaaaaaa", "aaaaaaaaaa"),
             (ok_email, NEW, NEW + "x")]
    for email, a, b in cases:
        _mock_getpass(monkeypatch, a, b)
        try:
            rp.main(["--email", email])
        except SystemExit:
            pass
    text = caplog.text
    for outcome in ("outcome=ok", "outcome=disabled", "outcome=not_admin",
                    "outcome=not_found", "outcome=weak_policy", "outcome=mismatch"):
        assert outcome in text, outcome
    assert "admin_password_reset via=cli" in text and "os_user=" in text
    assert ok_email not in text  # email đã được che
    out = text + capsys.readouterr().out
    assert NEW not in out and "scrypt$" not in out and "aaaaaaaaaa" not in out


def test_sql_echo_disabled_and_no_hash_in_output(monkeypatch, capsys):
    from api.database import engine
    email, _ = make_user()
    monkeypatch.setattr(engine, "echo", True)
    _mock_getpass(monkeypatch, NEW, NEW)
    rp.main(["--email", email])
    out = capsys.readouterr()
    assert engine.echo is False
    assert "scrypt$" not in out.out + out.err and NEW not in out.out + out.err


def test_db_error_generic_message(monkeypatch, capsys):
    from sqlalchemy.exc import OperationalError
    email, _ = make_user()

    def fail(*a, **k):
        raise OperationalError("UPDATE users SET password_hash=?", ("scrypt$secret",), Exception("x"))
    monkeypatch.setattr(rp, "reset_admin_password", fail)
    _mock_getpass(monkeypatch, NEW, NEW)
    with pytest.raises(SystemExit) as ei:
        rp.main(["--email", email])
    assert ei.value.code == 1
    out = capsys.readouterr().out
    assert "scrypt$" not in out and "UPDATE" not in out and "Traceback" not in out


def test_db_default_is_project_root_when_not_docker():
    """Mặc định native trỏ tới <root>/storage/db, không phải /app (M1)."""
    import subprocess, sys, os
    env = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "VULNGUARD_IN_DOCKER")}
    code = ("import os,sys; sys.modules.setdefault('api.main', type(sys)('api.main'));"
            "import scripts.reset_admin_password as r; print(os.environ['DATABASE_URL'])")
    if os.path.exists("/.dockerenv"):
        pytest.skip("chạy trong Docker")
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True,
                         cwd=str(rp.ROOT))
    assert str(rp.ROOT) in out.stdout, out.stderr
