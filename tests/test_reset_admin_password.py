"""Test lệnh CLI đặt lại mật khẩu ADMIN (scripts/reset_admin_password.py).

Dùng DB tạm của conftest (sqlite), mock getpass — không đụng DB thật, không nhập tay.
"""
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
