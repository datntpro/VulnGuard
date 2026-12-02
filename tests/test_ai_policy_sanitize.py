"""[#139] Sanitize policy AI theo TỪNG field (field hỏng → chỉ field đó về mặc định, giữ các field còn lại)
+ surface các mục allowlist / field đã lưu bị bỏ cho Settings › AI."""
import json

import pytest

from api.services.ai_policy import DEFAULT_POLICY, get_policy, is_allowed, policy_dropped, sanitize_policy

# [#151] giá trị mong đợi khi field đã lưu bị hỏng
STRICT = {"byok": "off", "scheduled_jobs_credential": "local_only", "custom_base_url": "off", "allowed": ["ollama:*"],
          "org_quota": {"usd_per_user_month": 0.01, "rpm_per_user": 1},
          "user_quota_own_keys": DEFAULT_POLICY["user_quota_own_keys"],
          "azure_deployment_models": DEFAULT_POLICY["azure_deployment_models"]}


def test_bad_field_does_not_wipe_other_fields():
    # Trước #139: một field hỏng làm normalize() raise → cả policy về default. Nay chỉ field hỏng mới reset.
    raw = {"byok": "bogus", "allowed": ["anthropic:*"], "scheduled_jobs_credential": "owner"}
    pol, rep = sanitize_policy(raw)
    assert pol["byok"] == "off"                               # field hạn chế hỏng → chặt
    assert pol["allowed"] == ["anthropic:*"]                # field tốt GIỮ NGUYÊN
    assert pol["scheduled_jobs_credential"] == "owner"
    assert rep["dropped_fields"] == ["byok"]
    assert rep["dropped_allowlist"] == []


@pytest.mark.parametrize("field,bad", [
    ("byok", "bogus"),
    ("scheduled_jobs_credential", "nope"),
    ("custom_base_url", "weird"),
    ("allowed", [123]),
    ("org_quota", "notadict"),
    ("user_quota_own_keys", {"rpm_per_user": -5}),
    ("azure_deployment_models", {"BAD KEY": "x"}),
    ("azure_deployment_models", "notadict"),
])
def test_each_bad_field_resets_only_itself(field, bad):
    # `fallback_to_org=False` là sentinel field tốt (không nằm trong danh sách test) phải luôn được giữ.
    raw = {"fallback_to_org": False, field: bad}
    pol, rep = sanitize_policy(raw)
    assert field in rep["dropped_fields"]
    assert pol[field] == STRICT[field]                      # chỉ field hỏng bị thay
    assert pol["fallback_to_org"] is False                 # field khác không bị kéo theo


def test_multiple_bad_fields_each_reported_good_ones_kept():
    raw = {"byok": "x", "custom_base_url": "y", "allowed": ["bedrock:*"], "fallback_to_org": False}
    pol, rep = sanitize_policy(raw)
    assert set(rep["dropped_fields"]) == {"byok", "custom_base_url"}
    assert pol["allowed"] == ["bedrock:*"] and pol["fallback_to_org"] is False
    assert pol["byok"] == "off" and pol["custom_base_url"] == "off"


def test_allowlist_entries_dropped_per_entry_and_reported():
    raw = {"base_url_allowlist": ["gw.corp.vn", "*.com", "bad url", "api.x.io:8443"]}
    pol, rep = sanitize_policy(raw)
    assert pol["base_url_allowlist"] == ["gw.corp.vn", "api.x.io:8443"]
    assert set(rep["dropped_allowlist"]) == {"*.com", "bad url"}
    assert rep["dropped_fields"] == []


def test_allowlist_not_a_list_is_reported():
    pol, rep = sanitize_policy({"base_url_allowlist": "gw.corp.vn"})
    assert pol["base_url_allowlist"] == []
    assert rep["dropped_allowlist"] and rep["dropped_fields"] == []


def test_valid_policy_roundtrips_with_empty_report():
    raw = {"byok": "required", "allowed": ["anthropic:*"], "base_url_allowlist": ["gw.corp.vn"],
           "org_quota": {"usd_per_user_month": 10}}
    pol, rep = sanitize_policy(raw)
    assert pol["byok"] == "required" and pol["allowed"] == ["anthropic:*"]
    assert pol["base_url_allowlist"] == ["gw.corp.vn"]
    assert pol["org_quota"]["usd_per_user_month"] == 10
    assert rep == {"dropped_fields": [], "dropped_allowlist": []}


def test_non_dict_policy_is_default():
    pol, rep = sanitize_policy("junk")
    assert pol == DEFAULT_POLICY
    assert rep == {"dropped_fields": [], "dropped_allowlist": []}


def test_get_policy_and_policy_dropped_via_cfg():
    cfg = {"policy": {"byok": "off", "custom_base_url": "nonsense", "base_url_allowlist": ["ok.corp.vn", "*"]}}
    pol = get_policy(cfg)
    assert pol["byok"] == "off"                                            # tốt → giữ
    assert pol["custom_base_url"] == "off"                                  # hỏng → chặt
    assert pol["base_url_allowlist"] == ["ok.corp.vn"]
    rep = policy_dropped(cfg)
    assert rep["dropped_fields"] == ["custom_base_url"]
    assert rep["dropped_allowlist"] == ["*"]


def test_settings_route_surfaces_dropped(tmp_path, monkeypatch):
    # Part 2: GET /api/ai/settings đưa report bị-bỏ ra cho admin (nguồn dữ liệu cho banner).
    # Gọi hàm route trực tiếp với user ADMIN giả → không tạo user thật (tránh lật `setup_required` của test khác).
    monkeypatch.setenv("AI_CONFIG_FILE", str(tmp_path / "ai.json"))
    monkeypatch.setenv("RUNTIME_SETTINGS_FILE", str(tmp_path / "rt.json"))
    (tmp_path / "ai.json").write_text(json.dumps({
        "provider": "anthropic", "mode": "local_only",
        "policy": {"byok": "bogus", "allowed": ["anthropic:*"], "base_url_allowlist": ["ok.corp.vn", "*"]}}))
    from api.auth_models import User, UserRole  # noqa: F401 — đăng ký bảng trước mọi query
    from api.database import Base, engine
    Base.metadata.create_all(bind=engine)       # chỉ tạo bảng (idempotent), KHÔNG thêm user
    from api.routes.ai_settings import get_settings

    class _Admin:
        role = UserRole.ADMIN
        id = "admin-test-139"

    out = get_settings(_Admin())
    assert out["policy"]["byok"] == "off"                   # hỏng → chặt (#151)
    assert out["policy"]["allowed"] == ["anthropic:*"]      # tốt → giữ
    assert out["policy_dropped"]["dropped_fields"] == ["byok"]
    assert out["policy_dropped"]["dropped_allowlist"] == ["*"]


def test_broken_org_quota_subkey_is_strict_and_valid_subkey_kept():
    pol, rep = sanitize_policy({"org_quota": {"usd_per_user_month": 10, "rpm_per_user": "abc"}})
    assert pol["org_quota"] == {"usd_per_user_month": 10.0, "rpm_per_user": 1}
    assert rep["dropped_fields"] == ["org_quota"]


def test_broken_restrictive_fields_never_widen_access(caplog):
    with caplog.at_level("WARNING", logger="api.services.ai_policy"):
        pol, rep = sanitize_policy({"allowed": "anthropic:*", "fallback_to_org": "false"})
    assert set(rep["dropped_fields"]) == {"allowed", "fallback_to_org"}
    assert not is_allowed(pol, "anthropic", "claude-x") and is_allowed(pol, "ollama", "llama3")
    assert pol["fallback_to_org"] is False
    assert "AUDIT" in caplog.text


def test_absent_fields_keep_permissive_defaults():
    pol, rep = sanitize_policy({})
    assert pol == DEFAULT_POLICY and rep["dropped_fields"] == []
