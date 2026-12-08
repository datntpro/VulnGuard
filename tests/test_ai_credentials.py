"""[AI PR-2] Credential store + crypto: owner-bound envelope, no plaintext getters, org migration, log filter."""
import copy
import importlib
import json
import logging
import pickle

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

KEY = "sk-ant-api03-SECRETSECRETSECRET-9fA1"


@pytest.fixture
def db():
    from api.database import Base
    from api import ai_cred_models  # noqa: F401
    from sqlalchemy.pool import StaticPool
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(eng, tables=[ai_cred_models.AiCredential.__table__, ai_cred_models.AiUsageEvent.__table__])
    sm = sessionmaker(bind=eng)
    s = sm()
    s._factory = sm
    yield s
    s.close()


@pytest.fixture
def svc():
    from api.services import ai_credentials
    return ai_credentials


@pytest.fixture
def ai(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_CONFIG_FILE", str(tmp_path / "ai.json"))
    from api.services import ai_config
    importlib.reload(ai_config)
    return ai_config


def _ctx(uid="u1", **kw):
    from api.services.llm_resolver import LLMContext
    return LLMContext(feature="pentest", user_id=uid, **kw)


def _mk(svc, db, uid="u1", provider="anthropic", label="a", secret=KEY, **kw):
    m = svc.create(db, scope="user", owner_user_id=uid, provider=provider, label=label, secret=secret,
                   created_by=uid, **kw)
    db.commit()
    return m["id"]


# ── round-trip / no plaintext ─────────────────────────────────────────────────
def test_round_trip_and_hint(svc, db):
    cid = _mk(svc, db)
    cred = svc.open_for_call(db, cid, _ctx())
    from api.services.llm_resolver import _build_cloud_client
    # secret chỉ giải mã khi dựng client (section → get_api_key)
    from api.services.ai_config import get_api_key
    assert get_api_key("anthropic", cred._cfg()) == KEY
    assert cred.provider == "anthropic" and cred.scope == "user"
    meta = svc.list_meta(db, owner_user_id="u1")[0]
    assert meta["key_hint"] == "…9fA1" and "secret_enc" not in meta
    assert KEY not in json.dumps(meta, default=str)


def test_secret_at_rest_is_not_plaintext(svc, db):
    cid = _mk(svc, db)
    raw = db.execute(text("select secret_enc from ai_credentials where id=:i"), {"i": cid}).scalar()
    assert KEY not in raw and "SECRETSECRET" not in raw


def test_no_plaintext_getter_in_public_api(svc):
    names = [n for n in dir(svc) if not n.startswith("_")]
    assert not [n for n in names if n.startswith(("get_secret", "decrypt", "reveal", "get_key"))]


def test_resolved_credential_repr_str_json_pickle_never_contain_key(svc, db):
    cred = svc.open_for_call(db, _mk(svc, db), _ctx())
    for out in (repr(cred), str(cred), f"{cred}", repr({"c": cred}), repr([cred])):
        assert KEY not in out and "SECRETSECRET" not in out
    assert "9fA1" in repr(cred) and "anthropic" in repr(cred)
    with pytest.raises(TypeError):
        json.dumps({"c": cred})
    for fn in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError):
            fn(cred)


# ── owner-bound envelope ──────────────────────────────────────────────────────
def test_swapped_secret_enc_between_rows_is_refused(svc, db):
    a = _mk(svc, db, uid="u1", label="a")
    b = _mk(svc, db, uid="u2", label="b", secret="sk-ant-api03-OTHEROTHEROTHER-zzzz")
    ea = db.execute(text("select secret_enc from ai_credentials where id=:i"), {"i": a}).scalar()
    db.execute(text("update ai_credentials set secret_enc=:e where id=:i"), {"e": ea, "i": b})
    db.commit()
    with pytest.raises(svc.CredentialError) as e:
        svc.open_for_call(db, b, _ctx("u2"))
    assert e.value.code == "AI_CRED_ENVELOPE_MISMATCH"


def test_row_owner_or_provider_tampered_is_refused(svc, db):
    cid = _mk(svc, db, uid="u1")
    db.execute(text("update ai_credentials set owner_user_id='u2' where id=:i"), {"i": cid})
    db.commit()
    with pytest.raises(svc.CredentialError):
        svc.open_for_call(db, cid, _ctx("u2"))
    db.execute(text("update ai_credentials set owner_user_id='u1', provider='openai' where id=:i"), {"i": cid})
    db.commit()
    with pytest.raises(svc.CredentialError):
        svc.open_for_call(db, cid, _ctx("u1"))


def test_wrong_owner_ctx_refused(svc, db):
    from api.services.llm_resolver import RouteRefused
    cid = _mk(svc, db, uid="u1")
    with pytest.raises(RouteRefused) as e:
        svc.open_for_call(db, cid, _ctx("u2"))
    assert e.value.code == "AI_CRED_FORBIDDEN"
    with pytest.raises(RouteRefused):
        svc.open_for_call(db, cid, _ctx(None))           # job hệ thống không dùng key của user


def test_garbage_and_wrong_key_fail_closed(svc, db, monkeypatch):
    cid = _mk(svc, db)
    db.execute(text("update ai_credentials set secret_enc='not-a-token' where id=:i"), {"i": cid})
    db.commit()
    with pytest.raises(svc.CredentialError) as e:
        svc.open_for_call(db, cid, _ctx())
    assert e.value.code == "AI_CRED_DECRYPT_FAILED"


def test_create_rejects_bad_scope_owner(svc, db):
    with pytest.raises(svc.CredentialError):
        svc.create(db, scope="org", owner_user_id="u1", provider="anthropic", label="x", secret=KEY)
    with pytest.raises(svc.CredentialError):
        svc.create(db, scope="user", owner_user_id=None, provider="anthropic", label="x", secret=KEY)


def test_key_rotation_via_previous_secret(svc, db, monkeypatch):
    from api import security
    cid = _mk(svc, db)
    old = security.get_secret_key()
    monkeypatch.setattr(security, "_secret_cache", b"brand-new-secret-key-xxxxxxxxxxxxxxxxxxxxxxxx")
    with pytest.raises(svc.CredentialError):
        svc.open_for_call(db, cid, _ctx())
    monkeypatch.setenv("VULNGUARD_SECRET_KEY_PREVIOUS", old.decode())
    assert svc.reencrypt_all(db) == 1
    monkeypatch.delenv("VULNGUARD_SECRET_KEY_PREVIOUS")
    svc.open_for_call(db, cid, _ctx())                    # đọc được chỉ với khoá mới


# ── rotate / revoke / disable / purge ─────────────────────────────────────────
def test_rotate_keeps_cid_and_swaps_secret(svc, db):
    from api.services.ai_config import get_api_key
    cid = _mk(svc, db)
    svc.rotate(db, cid, "sk-ant-api03-NEWNEWNEWNEWNEW-abcd")
    db.commit()
    cred = svc.open_for_call(db, cid, _ctx())
    assert get_api_key("anthropic", cred._cfg()).endswith("abcd")
    assert svc.list_meta(db)[0]["key_hint"] == "…abcd" and svc.list_meta(db)[0]["rotated_at"]


def test_delete_tombstones_and_fails_closed(svc, db):
    from api.services.llm_resolver import RouteRefused
    cid = _mk(svc, db)
    svc.delete(db, cid, actor="u1")
    db.commit()
    assert db.execute(text("select secret_enc, status from ai_credentials where id=:i"), {"i": cid}).one() == (None, "revoked")
    with pytest.raises(RouteRefused) as e:
        svc.open_for_call(db, cid, _ctx())
    assert e.value.code == "AI_CRED_REVOKED"
    with pytest.raises(svc.CredentialError):
        svc.rotate(db, cid, "x" * 20)


def test_disable_for_user_and_purge_after_30_days(svc, db):
    from datetime import datetime, timedelta
    a, b = _mk(svc, db, uid="u1", label="a"), _mk(svc, db, uid="u2", label="b")
    assert svc.disable_for_user(db, "u1") == 1
    svc.revoke(db, b, actor="admin")
    db.commit()
    st = dict(db.execute(text("select id, status from ai_credentials")).all())
    assert st == {a: "disabled", b: "revoked"}
    assert svc.purge_expired(db) == 0                      # chưa đủ 30 ngày
    assert svc.purge_expired(db, now=datetime.utcnow() + timedelta(days=31)) == 2
    assert svc.list_meta(db) == []


def test_one_default_per_user(svc, db):
    from sqlalchemy.exc import IntegrityError
    _mk(svc, db, label="a", is_default=True)
    with pytest.raises(IntegrityError):
        _mk(svc, db, label="b", is_default=True)
    db.rollback()
    _mk(svc, db, uid="u2", label="a", is_default=True)     # user khác thì được


def test_audit_log_has_no_key(svc, db, caplog):
    caplog.set_level(logging.INFO, logger="vulnguard.audit.ai")
    cid = _mk(svc, db)
    svc.rotate(db, cid, "sk-ant-api03-ROTATEDROTATED-wxyz")
    assert "ai_cred action=create" in caplog.text and "ai_cred action=rotate" in caplog.text
    assert "SECRET" not in caplog.text and "ROTATED" not in caplog.text and KEY not in caplog.text


# ── migration of org config (§4.10) ───────────────────────────────────────────
def _org_cfg(ai, **extra):
    base = {"provider": "anthropic", "anthropic": {"api_key": KEY},
            "openai": {"api_key": "sk-proj-OPENAIOPENAIOPENAIOPENAI-qwer", "base_url": "https://gw.example/v1"}}
    base.update(extra)
    return ai.validate_and_save(base)


def test_migration_creates_org_rows_idempotent_and_keeps_old_fields(svc, db, ai):
    from api.services.ai_config import get_api_key
    _org_cfg(ai)
    assert svc.migrate_org_config(db) == 2
    rows = {r["provider"]: r for r in svc.list_meta(db, scope="org")}
    assert set(rows) == {"anthropic", "openai"}
    assert rows["anthropic"]["key_hint"] == "…9fA1" and rows["anthropic"]["owner_user_id"] is None
    assert rows["openai"]["params"]["base_url"] == "https://gw.example/v1"
    cfg = ai.load_config()
    assert cfg["migrations"]["creds_v1"] is True and cfg["org_credential_id"] == rows["anthropic"]["id"]
    assert get_api_key("anthropic", cfg) == KEY            # api_key_enc cũ còn nguyên (rollback)
    assert svc.migrate_org_config(db) == 0                  # idempotent
    assert len(svc.list_meta(db)) == 2
    # đường org vẫn chạy sau migrate: mở credential đã migrate + resolver cũ
    from api.services.llm_resolver import LLMContext, resolve, Cloud
    cred = svc.open_for_call(db, rows["anthropic"]["id"], LLMContext(feature="pentest", user_id="anyone"))
    assert get_api_key("anthropic", cred._cfg()) == KEY and cred.scope == "org"
    assert isinstance(resolve(LLMContext(feature="pentest")), Cloud)


def test_migration_keyless_selected_provider(svc, db, ai):
    ai.validate_and_save({"provider": "bedrock", "bedrock": {"auth_mode": "aws_chain", "region": "ap-southeast-1"}})
    assert svc.migrate_org_config(db) == 1
    r = svc.list_meta(db, scope="org")[0]
    assert r["provider"] == "bedrock" and not r["has_secret"] and r["params"]["region"] == "ap-southeast-1"
    assert ai.load_config()["org_credential_id"] == r["id"]


def test_migration_rollback_on_failure_leaves_old_config_usable(svc, db, ai, monkeypatch):
    from api.services.ai_config import get_api_key
    _org_cfg(ai)
    real, calls = svc.create, {"n": 0}

    def flaky(*a, **kw):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("disk full")
        return real(*a, **kw)
    monkeypatch.setattr(svc, "create", flaky)
    with pytest.raises(RuntimeError):
        svc.migrate_org_config(db)
    assert svc.list_meta(db) == []                          # hàng đầu đã rollback
    cfg = ai.load_config()
    assert not (cfg.get("migrations") or {}).get("creds_v1") and "org_credential_id" not in cfg
    assert get_api_key("anthropic", cfg) == KEY             # cấu hình cũ vẫn đọc được
    monkeypatch.setattr(svc, "create", real)
    assert svc.migrate_org_config(db) == 2                  # chạy lại sau khi sửa lỗi


def test_migration_empty_config_sets_flag_only(svc, db, ai):
    assert svc.migrate_org_config(db) == 0
    assert ai.load_config()["migrations"]["creds_v1"] is True and svc.list_meta(db) == []


def test_validate_and_save_preserves_migration_keys(svc, db, ai):
    _org_cfg(ai)
    svc.migrate_org_config(db)
    ai.validate_and_save({"mode": "hybrid"})
    cfg = ai.load_config()
    assert cfg["migrations"]["creds_v1"] and cfg["org_credential_id"]


# ── log filter ────────────────────────────────────────────────────────────────
SECRETS = [
    "sk-ant-api03-AAAAAAAAAAAAAAAAAAAA", "sk-" + "a" * 30, "sk-or-v1-" + "b" * 30,
    "ABSK" + "c" * 30, "ksk_" + "d" * 24, "AIza" + "e" * 35, "ghp_" + "f" * 36, "github_pat_" + "g" * 30,
    "AKIA" + "H" * 16,
]


@pytest.fixture
def masked_log():
    from api import log_redaction
    log_redaction.install()
    lg = logging.getLogger("vg.test.mask")
    lg.setLevel(logging.DEBUG)
    return lg


@pytest.mark.parametrize("secret", SECRETS)
def test_log_filter_masks_every_pattern(masked_log, caplog, secret):
    caplog.set_level(logging.DEBUG)
    masked_log.info("calling provider with %s ok", secret)
    masked_log.warning(f"fstring {secret}")
    assert secret not in caplog.text and "REDACTED" in caplog.text


def test_log_filter_masks_headers_query_and_exceptions(masked_log, caplog):
    caplog.set_level(logging.DEBUG)
    masked_log.debug("hdr Authorization: Bearer abcdefghijklmnop1234 x-api-key: zzzzzzzzzzzz9999 GET /v1?key=SEKRETQS12345&a=1")
    try:
        raise ValueError("boom sk-ant-api03-TRACEBACKSECRET12345")
    except ValueError:
        masked_log.exception("failed")
    for leak in ("abcdefghijklmnop1234", "zzzzzzzzzzzz9999", "SEKRETQS12345", "TRACEBACKSECRET12345"):
        assert leak not in caplog.text
    assert "Traceback" in caplog.text


def test_log_filter_masks_azure_key_and_gcp_sa(masked_log, caplog):
    caplog.set_level(logging.DEBUG)
    masked_log.info('api-key: 0123456789abcdef0123456789abcdef and "private_key_id": "%s" svc@proj.iam.gserviceaccount.com', "a" * 40)
    assert "0123456789abcdef0123456789abcdef" not in caplog.text and "a" * 40 not in caplog.text
    assert "gserviceaccount" not in caplog.text


def test_sdk_debug_guard_only_in_production(monkeypatch):
    from api import log_redaction
    monkeypatch.setenv("ANTHROPIC_LOG", "debug")
    log_redaction.check_sdk_debug_env("development")        # không raise
    with pytest.raises(RuntimeError):
        log_redaction.check_sdk_debug_env("production")
    monkeypatch.setenv("ANTHROPIC_LOG", "info")
    monkeypatch.setenv("OPENAI_LOG", "DEBUG")
    with pytest.raises(RuntimeError):
        log_redaction.check_sdk_debug_env("production")


def test_prompt_redaction_covers_new_patterns():
    from scanner.cloud_ai import redact
    out = redact('api-key: 0123456789abcdef0123456789abcdef  "private_key_id": "' + "b" * 40 + '"')
    assert "0123456789abcdef0123456789abcdef" not in out and "b" * 40 not in out


def test_startup_does_not_raise_on_migration_error(svc, monkeypatch):
    monkeypatch.setattr(svc, "migrate_org_config", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    svc.startup()


# ── verify round (PR114): B1 scope flip, B2 log patterns, S1 params, S2 replay, S3 sync ──────────────
def _sql(db, q, **kw):
    db.execute(text(q), kw)
    db.commit()


def test_b1_scope_flip_user_to_org_refused(svc, db):
    from api.services.llm_resolver import RouteRefused
    cid = _mk(svc, db, uid="u1")
    _sql(db, "update ai_credentials set scope='org' where id=:i", i=cid)      # owner_user_id vẫn u1
    for who in ("u1", "attacker", None):
        with pytest.raises((svc.CredentialError, RouteRefused)):
            svc.open_for_call(db, cid, _ctx(who))
    _sql(db, "update ai_credentials set owner_user_id=NULL where id=:i", i=cid)  # lật cả owner
    with pytest.raises(svc.CredentialError) as e:
        svc.open_for_call(db, cid, _ctx("attacker"))
    assert e.value.code == "AI_CRED_ENVELOPE_MISMATCH"


def test_b1_org_row_cannot_be_created_from_user_path(svc, db):
    with pytest.raises(svc.CredentialError) as e:
        svc.create(db, scope="org", provider="anthropic", label="x", secret=KEY)
    assert e.value.code == "AI_CRED_FORBIDDEN"
    svc.create(db, scope="org", provider="anthropic", label="x", secret=KEY, admin_path=True)


def test_b1_org_row_flipped_to_user_refused(svc, db):
    m = svc.create(db, scope="org", provider="anthropic", label="o", secret=KEY, admin_path=True)
    db.commit()
    _sql(db, "update ai_credentials set scope='user', owner_user_id='u9' where id=:i", i=m["id"])
    with pytest.raises(svc.CredentialError):
        svc.open_for_call(db, m["id"], _ctx("u9"))


def test_s1_base_url_edit_refused_and_update_params_reseals(svc, db):
    cid = _mk(svc, db, provider="openai", params={"base_url": "https://gw.example/v1", "model": "gpt-4o"})
    _sql(db, "update ai_credentials set params=:p where id=:i",
         p=json.dumps({"base_url": "https://evil.example/v1", "model": "gpt-4o"}), i=cid)
    with pytest.raises(svc.CredentialError) as e:
        svc.open_for_call(db, cid, _ctx())
    assert e.value.code == "AI_CRED_ENVELOPE_MISMATCH"
    # đường hợp lệ: update_params (chủ đã mở được) re-seal → dùng được, và đổi model (không bị ràng buộc) không cần seal
    cid2 = _mk(svc, db, provider="openai", label="b", params={"base_url": "https://gw.example/v1"})
    svc.update_params(db, cid2, {"base_url": "https://gw2.example/v1"})
    db.commit()
    svc.open_for_call(db, cid2, _ctx())


def test_s2_old_ciphertext_replay_after_rotate_refused(svc, db):
    cid = _mk(svc, db)
    old = db.execute(text("select secret_enc from ai_credentials where id=:i"), {"i": cid}).scalar()
    svc.rotate(db, cid, "sk-ant-api03-NEWNEWNEWNEWNEW-abcd")
    db.commit()
    _sql(db, "update ai_credentials set secret_enc=:e where id=:i", e=old, i=cid)
    with pytest.raises(svc.CredentialError) as e:
        svc.open_for_call(db, cid, _ctx())
    assert e.value.code == "AI_CRED_ENVELOPE_MISMATCH"


def test_s2_revoked_row_cannot_be_resurrected(svc, db):
    cid = _mk(svc, db)
    old = db.execute(text("select secret_enc from ai_credentials where id=:i"), {"i": cid}).scalar()
    svc.delete(db, cid)
    db.commit()
    _sql(db, "update ai_credentials set secret_enc=:e, status='valid' where id=:i", e=old, i=cid)
    with pytest.raises(svc.CredentialError):
        svc.open_for_call(db, cid, _ctx())


def test_s3_legacy_save_syncs_org_row(svc, db, ai, monkeypatch):
    from api.services.ai_config import get_api_key
    monkeypatch.setattr("api.database.SessionLocal", db._factory)
    _org_cfg(ai)
    svc.migrate_org_config(db)
    new = "sk-ant-api03-ROTATEDVIALEGACY-wxyz"
    ai.validate_and_save({"anthropic": {"api_key": new, "model": "claude-x"}})
    row = [r for r in svc.list_meta(db, scope="org") if r["provider"] == "anthropic"][0]
    assert row["key_hint"] == "…wxyz" and row["params"]["model"] == "claude-x"
    cred = svc.open_for_call(db, row["id"], _ctx("anyone"))
    assert get_api_key("anthropic", cred._cfg()) == new
    ai.validate_and_save({"anthropic": {"clear_api_key": True}})
    row = [r for r in svc.list_meta(db, scope="org") if r["provider"] == "anthropic"][0]
    assert row["has_secret"] is False


def test_s3_skipped_provider_leaves_flag_unset(svc, db, ai, monkeypatch):
    _org_cfg(ai)
    import api.security as sec
    real = sec.decrypt_secret
    monkeypatch.setattr(sec, "decrypt_secret", lambda t: None if t else real(t))
    svc.migrate_org_config(db)
    assert not (ai.load_config().get("migrations") or {}).get("creds_v1")


POCS = [
    "openai sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
    "svc sk-svcacct-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
    "cfg api_key='Zk39fJQpw0aLmNcVb'",
    "cfg api_key=\"plainSecretValue99\"",
    "headers {'x-api-key': 'abc123DEF456ghi'}",
    "headers {'Authorization': 'Bearer abcdefgh12345678'}",
    "kwargs {'api_key': 'sk-proj-ZZZZZZZZZZZZZZZZZZZZZZZZ'}",
    "blob aB3dE5gH7jK9mN1pQ3sT5vX7zA9cD1fG3hJ5kL7mN",   # token entropy cao, không có tên gợi ý
]


@pytest.mark.parametrize("line", POCS)
def test_b2_log_pocs_masked(masked_log, caplog, line):
    caplog.set_level(logging.DEBUG)
    masked_log.info(line)
    out = caplog.text
    for leak in ("AbCdEfGhIjKl", "Zk39fJQpw0aLmNcVb", "plainSecretValue99", "abc123DEF456ghi",
                 "abcdefgh12345678", "ZZZZZZZZZZZZ", "aB3dE5gH7jK9"):
        assert leak not in out


def test_b2_no_false_positive_on_hashes_and_plain_text(masked_log, caplog):
    caplog.set_level(logging.DEBUG)
    masked_log.info("sha %s scan done in 12s user=alice", "a" * 40)
    assert "a" * 40 in caplog.text and "scan done" in caplog.text


# ── re-verify round: linear masking, env-style names, org unique ─────────────────────────────────────
@pytest.mark.parametrize("line", ["ANTHROPIC_API_KEY=abcd1234efgh5678", "OPENAI_API_KEY: 'zz11yy22xx33ww44'",
                                  "export OPENROUTER_API_KEY=plainvalue12345", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI12345"])
def test_env_style_assignments_masked(masked_log, caplog, line):
    caplog.set_level(logging.DEBUG)
    masked_log.info(line)
    for leak in ("abcd1234efgh5678", "zz11yy22xx33ww44", "plainvalue12345", "wJalrXUtnFEMI12345"):
        assert leak not in caplog.text


@pytest.mark.parametrize("payload", [
    "-".join(["abcDEF123"] * 120_000),            # chuỗi nối bằng '-' (trường hợp bậc hai cũ)
    "_".join(["x1Y"] * 330_000),
    "A" * 1_000_000,
    "sk-" + "a1B" * 330_000,
    "eyJ" + "a" * 1_000_000,
])
def test_mask_is_linear_on_1mb_line(payload):
    import time
    from api import log_redaction
    t = time.perf_counter()
    out = log_redaction.mask(payload[:1_000_000])
    dt = time.perf_counter() - t
    assert dt < 0.1, f"mask took {dt:.3f}s"
    assert len(out) < 40_000 and "truncated" in out


def test_entropy_rule_still_masks_inside_cap(masked_log, caplog):
    caplog.set_level(logging.DEBUG)
    masked_log.info("pad " + "x " * 100 + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cD1fG3hJ5kL7mN")
    assert "aB3dE5gH7jK9" not in caplog.text


def test_org_row_unique_per_provider(svc, db):
    from sqlalchemy.exc import IntegrityError
    svc.create(db, scope="org", provider="anthropic", label="a", secret=KEY, admin_path=True)
    db.commit()
    with pytest.raises(IntegrityError):
        svc.create(db, scope="org", provider="anthropic", label="b", secret=KEY, admin_path=True)
        db.commit()
    db.rollback()
    svc.create(db, scope="org", provider="openai", label="a", secret=KEY, admin_path=True)   # provider khác OK
    db.commit()


# ── provider của plugin: lưu được qua API cấu hình / credential (#203) ──────

PLUG_KEY = "plug-SECRETSECRETSECRET-7zQ9"


@pytest.fixture
def plug(monkeypatch, ai):
    """Đăng ký 2 provider như plugin làm (SAU khi các module đã import); không rò sang test khác."""
    from api.services import ai_providers
    monkeypatch.setattr(ai_providers, "_REGISTRY", dict(ai_providers._REGISTRY))
    monkeypatch.setattr(ai_providers, "_frozen", False)
    built = []

    class Client:
        async def close(self):
            pass

    def build(cfg, http_client):
        built.append(cfg)
        return Client(), "plug-1", "openai"

    for name, user in (("plug_ai", True), ("plug_org", False)):
        ai_providers.register_provider(name, family_fn=lambda s: (s.get("model") or "plug-1", "openai"),
                                       client_builder=build, user_allowed=user)
    ai_providers.built = built
    yield ai_providers
    del ai_providers.built


@pytest.fixture
def api(monkeypatch):
    from api.ai_cred_models import AiCredential
    from api.auth_models import UserRole
    from api.database import Base, SessionLocal, engine
    from tests._authutil import bearer, login, make_user, new_client
    Base.metadata.create_all(bind=engine)
    s = SessionLocal()
    s.query(AiCredential).delete()
    s.commit()
    s.close()

    async def probe(route):
        return {"ok": True, "code": "VALID", "model": route.model, "latency_ms": 1, "tools": True, "json": True}

    monkeypatch.setattr("api.routes.ai_credentials._probe", probe)
    monkeypatch.setattr("api.routes.ai_credentials._throttle", lambda uid: None)

    def who(role):
        email, uid = make_user(role)
        c = new_client()
        return c, bearer(login(c, email)), uid

    return who, UserRole


@pytest.mark.parametrize("path", ["/api/ai/config", "/api/ai/settings"])
def test_plugin_provider_saved_through_config_api(plug, ai, api, path):
    who, roles = api
    c, h, _ = who(roles.ADMIN)
    r = c.put(path, json={"provider": "plug_ai", "mode": "cloud_only",
                          "plug_ai": {"api_key": PLUG_KEY, "model": "plug-2"}}, headers=h)
    assert r.status_code == 200, r.text
    assert PLUG_KEY not in r.text and "api_key_enc" not in r.text
    assert r.json()["plug_ai"] == {"model": "plug-2", "api_key_set": True, "api_key_hint": r.json()["plug_ai"]["api_key_hint"]}
    raw = open(ai._path(), encoding="utf-8").read()
    assert PLUG_KEY not in raw and ai.get_api_key("plug_ai") == PLUG_KEY
    settings = c.get("/api/ai/settings", headers=h).json()
    assert settings["providers_available"][-2:] == ["plug_ai", "plug_org"]
    assert settings["provider"] == "plug_ai"


def test_plugin_provider_without_section_is_routable(plug, ai):
    from api.services import llm_resolver as lr
    cfg = ai.validate_and_save({"provider": "plug_ai"})
    assert cfg["plug_ai"] == {}
    assert isinstance(lr.cloud_route_for(cfg), lr.Cloud)
    with pytest.raises(ValueError):
        ai.validate_and_save({"plug_ai": "not an object"})


def test_plugin_provider_connection_test(plug, ai, api, monkeypatch):
    from api.services import ai_probe
    who, roles = api
    c, h, _ = who(roles.ADMIN)
    seen = []

    async def probe(route, **kw):
        seen.append(route)
        return ai_probe.ProbeResult(False, "NETWORK", route.model, 1, None, None, None)

    monkeypatch.setattr(ai_probe, "probe_cloud", probe)
    monkeypatch.setattr(ai_probe, "throttle", lambda uid: None)
    r = c.post("/api/ai/test", json={"provider": "plug_ai", "api_key": PLUG_KEY}, headers=h)
    assert r.status_code == 200 and r.json()["provider"] == "plug_ai", r.text
    assert PLUG_KEY not in r.text and seen[0].provider == "plug_ai"
    assert c.post("/api/ai/test", json={"provider": "nope"}, headers=h).status_code == 422


def test_removed_plugin_key_stays_hidden_and_unusable(plug, ai, api):
    from api.services import llm_resolver as lr
    who, roles = api
    c, h, _ = who(roles.ADMIN)
    ai.validate_and_save({"provider": "plug_ai", "plug_ai": {"api_key": PLUG_KEY}})
    del plug._REGISTRY["plug_ai"]                                   # gỡ plugin, khởi động lại
    r = c.get("/api/ai/config", headers=h)
    assert PLUG_KEY not in r.text and "api_key_enc" not in r.text
    assert isinstance(lr.cloud_route_for(ai.load_config()), lr.Refuse)
    assert ai.validate_and_save({"mode": "hybrid"})["provider"] == "plug_ai"     # lưu phần khác vẫn được
    r = c.put("/api/ai/settings", json={"provider": "plug_ai", "mode": "cloud_only"}, headers=h)
    assert r.status_code == 200, r.text
    with pytest.raises(ValueError, match="provider"):
        ai.validate_and_save({"provider": "plug_org_gone"})
    # gửi lại section cũ kèm key mới: vẫn được mã hoá
    r = c.put("/api/ai/config", json={"provider": "anthropic", "plug_ai": {"api_key": PLUG_KEY + "2"}}, headers=h)
    assert r.status_code == 200 and PLUG_KEY not in r.text
    assert PLUG_KEY not in open(ai._path(), encoding="utf-8").read()


def test_plugin_org_config_syncs_to_credential_row(plug, ai, db, svc):
    from api.ai_cred_models import AiCredential
    cfg = ai.validate_and_save({"provider": "plug_org",
                                "plug_org": {"api_key": PLUG_KEY, "model": "m", "base_url": "https://x.example",
                                             "client_secret": "not-copied"}})
    svc.migrate_org_config(db, cfg)
    row = db.query(AiCredential).filter(AiCredential.provider == "plug_org").one()
    assert row.scope == "org" and row.params == {"model": "m", "base_url": "https://x.example"}
    assert PLUG_KEY not in row.secret_enc
    assert ai.load_config()["org_credential_id"] == row.id


def test_plugin_provider_user_credential_api(plug, api, monkeypatch):
    from api.database import SessionLocal
    from api.services import ai_credentials, llm_resolver as lr
    who, roles = api
    c, h, uid = who(roles.ANALYST)
    r = c.post("/api/me/ai-credentials", json={"provider": "plug_ai", "secret": PLUG_KEY}, headers=h)
    assert r.status_code == 201, r.text
    body = r.json()
    assert (body["provider"], body["model"]) == ("plug_ai", "plug-1") and PLUG_KEY not in r.text
    cid = body["id"]
    assert c.patch(f"/api/me/ai-credentials/{cid}", json={"model": "plug-3"}, headers=h).json()["model"] == "plug-3"
    assert c.put(f"/api/me/ai-credentials/{cid}/secret", json={"secret": PLUG_KEY + "2"}, headers=h).status_code == 200
    # không user_allowed / không đăng ký → như cũ
    for provider in ("plug_org", "vertex", "openai_compatible", "nope"):
        r = c.post("/api/me/ai-credentials", json={"provider": provider, "secret": PLUG_KEY}, headers=h)
        assert r.status_code == 422 and r.json()["detail"]["code"] == "AI_BAD_PROVIDER", provider
    # gỡ plugin: hàng còn đó, không dùng được, vẫn xoá được
    del plug._REGISTRY["plug_ai"]
    monkeypatch.setattr(ai_credentials, "open_for_call", lambda *a: pytest.fail("opened a removed plugin's key"))
    s = SessionLocal()
    try:
        own = lr.route_for_own_credential(s, cid, uid)
    finally:
        s.close()
    default = lr.resolve(lr.LLMContext(feature="reanalyze", user_id=uid))
    for route in (own, default):
        assert isinstance(route, lr.Refuse) and route.code == lr.AI_BAD_PROVIDER, route
    assert c.get("/api/me/ai-credentials", headers=h).json()["credentials"][0]["id"] == cid
    t = c.post(f"/api/me/ai-credentials/{cid}/test", headers=h)
    assert t.json()["ok"] is False and t.json()["code"] == "AI_BAD_PROVIDER", t.text
    r = c.patch(f"/api/me/ai-credentials/{cid}", json={"model": "x"}, headers=h)
    assert r.status_code == 422 and r.json()["detail"]["code"] == "AI_BAD_PROVIDER", r.text
    assert c.delete(f"/api/me/ai-credentials/{cid}", headers=h).status_code == 204


def test_builtin_providers_unchanged_without_plugins(ai, api):
    who, roles = api
    c, h, _ = who(roles.ADMIN)
    r = c.put("/api/ai/settings", json={"provider": "openai", "openai": {"api_key": KEY}}, headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["providers_available"] == ["anthropic", "bedrock", "openai", "openrouter", "azure_openai",
                                               "gemini", "vertex", "openai_compatible"]
    assert c.put("/api/ai/config", json={"provider": "plug_ai"}, headers=h).status_code == 422
    r = c.post("/api/me/ai-credentials", json={"provider": "anthropic", "secret": KEY}, headers=h)
    assert r.status_code == 201, r.text


# ── trường kiểu bí mật trong section provider: mã hoá, không bao giờ trả ra ──

SECRETS = {"token": "tok-PLAINVALUE-111", "client_secret": "cs-PLAINVALUE-222", "password": "pw-PLAINVALUE-333",
           "x_api_key": "xk-PLAINVALUE-444", "headers": {"Authorization": "Bearer hdr-PLAINVALUE-555"},
           "extra": [{"refresh_token": "rt-PLAINVALUE-666"}], "credentials": {"user": "u", "pass": "PLAINVALUE-777"}}


def _no_plain(*texts):
    for text in texts:
        assert "PLAINVALUE" not in text and "_enc" not in text, text


@pytest.mark.parametrize("section", ["plug_org", "openai", "anthropic", "azure_openai", "stale_gone"])
def test_secret_like_fields_never_reach_a_get(plug, ai, api, section):
    who, roles = api
    admin, ah, _ = who(roles.ADMIN)
    viewer, vh, _ = who(roles.VIEWER)
    r = admin.put("/api/ai/settings", json={section: {**SECRETS, "model": "m-1"}}, headers=ah)
    assert r.status_code == 200, r.text
    raw = open(ai._path(), encoding="utf-8").read()
    assert "PLAINVALUE" not in raw
    _no_plain(r.text)
    for client, headers in ((viewer, vh), (admin, ah)):
        for path in ("/api/ai/config", "/api/ai/settings"):
            got = client.get(path, headers=headers)
            assert got.status_code == 200
            _no_plain(got.text)
            sec = got.json()[section]
            assert sec["token_set"] and sec["client_secret_set"] and sec["password_set"] and sec["x_api_key_set"]
            assert sec["headers"] == {"Authorization_set": True} and sec["extra"] == [{"refresh_token_set": True}]
            assert sec["model"] == "m-1"
    stored = ai.load_config()[section]
    assert ai.get_secret(stored, "token") == SECRETS["token"]
    assert ai.get_secret(stored, "client_secret") == SECRETS["client_secret"]
    # gửi lại đúng những gì GET trả (cờ _set) + giá trị rỗng: bí mật giữ nguyên; client không cài được ciphertext
    sent = {**admin.get("/api/ai/config", headers=ah).json()[section], "token": "", "password": None,
            "client_secret_enc": "gAAAA-forged"}
    assert admin.put("/api/ai/config", json={section: sent}, headers=ah).status_code == 200
    stored = ai.load_config()[section]
    assert ai.get_secret(stored, "token") == SECRETS["token"]
    assert ai.get_secret(stored, "client_secret") == SECRETS["client_secret"]
    assert not [k for k in stored if k.endswith("_set")]
    # đổi và xoá
    admin.put("/api/ai/config", json={section: {"token": "tok-PLAINVALUE-new", "clear_password": True}}, headers=ah)
    stored = ai.load_config()[section]
    assert ai.get_secret(stored, "token") == "tok-PLAINVALUE-new" and ai.get_secret(stored, "password") is None
    assert "PLAINVALUE" not in open(ai._path(), encoding="utf-8").read()


def test_declared_secret_field_with_an_ordinary_name(plug, ai):
    plug.register_provider("plug_decl", family_fn=lambda s: ("m", "openai"), client_builder=print,
                           secret_fields=("pin",))
    cfg = ai.validate_and_save({"plug_decl": {"pin": "PLAINVALUE-pin", "model": "m"}})
    assert "pin" not in cfg["plug_decl"] and ai.get_secret(cfg["plug_decl"], "pin") == "PLAINVALUE-pin"
    assert ai.public_config()["plug_decl"]["pin_set"] is True
    del plug._REGISTRY["plug_decl"]                       # gỡ plugin: vẫn che, và giá trị gửi mới vẫn được mã hoá
    ai.validate_and_save({"plug_decl": {"pin": "PLAINVALUE-pin2"}})
    _no_plain(json.dumps(ai.public_config()))
    assert "PLAINVALUE" not in open(ai._path(), encoding="utf-8").read()
    with pytest.raises(ValueError):
        plug.register_provider("bad", family_fn=print, client_builder=print, secret_fields="pin")


def test_plaintext_stored_by_an_earlier_version_is_hidden_then_encrypted(ai):
    legacy = {"openai": {"token": "tok-PLAINVALUE", "api_key": "k-PLAINVALUE"}, "gone": {"password": "p-PLAINVALUE"},
              "client_secret": "top-PLAINVALUE"}
    with open(ai._path(), "w", encoding="utf-8") as f:
        json.dump(legacy, f)
    public = ai.public_config()
    _no_plain(json.dumps(public))
    assert public["openai"]["token_set"] and public["openai"]["api_key_set"] and public["gone"]["password_set"]
    assert ai.get_secret(ai.load_config()["openai"], "token") == "tok-PLAINVALUE"       # đọc được trước khi ghi
    assert ai.encrypt_stored_secrets() is True
    raw = open(ai._path(), encoding="utf-8").read()
    assert "PLAINVALUE" not in raw and set(json.loads(raw)) == set(legacy) - {"client_secret"} | {"client_secret_enc"}
    stored = ai.load_config()
    assert ai.get_secret(stored["openai"], "token") == "tok-PLAINVALUE"
    assert ai.get_api_key("openai", stored) == "k-PLAINVALUE"
    assert ai.encrypt_stored_secrets() is False


def test_default_config_has_nothing_treated_as_a_new_secret(ai):
    cfg = ai.load_config()
    before = copy.deepcopy(cfg)
    assert ai._encrypt_secrets(cfg) is False and cfg == before
    cfg["anthropic"]["wif"]["identity_token_file"] = "/var/run/token"
    cfg["org_credential_id"] = "abc"
    cfg["migrations"] = {"creds_v1": True}
    cfg["hybrid"]["max_tokens"] = 5
    assert ai._encrypt_secrets(cfg) is False
    saved = ai.validate_and_save({"privacy": {"redact_secrets": False}, "policy": {"user_quota_own_keys": {"rpm_per_user": 5}}})
    assert saved["privacy"]["redact_secrets"] is False and saved["policy"]["user_quota_own_keys"]["rpm_per_user"] == 5


def test_connection_test_to_a_new_destination_drops_every_saved_secret(plug, ai, api, monkeypatch):
    from api.services import ai_probe
    who, roles = api
    c, h, _ = who(roles.ADMIN)
    ai.validate_and_save({"provider": "plug_org", "plug_org": {"api_key": PLUG_KEY, "client_secret": "cs-1"}})
    seen = []

    async def probe(route, **kw):
        seen.append(route.credential._cfg()["plug_org"])
        return ai_probe.ProbeResult(False, "NETWORK", route.model, 1, None, None, None)

    monkeypatch.setattr(ai_probe, "probe_cloud", probe)
    monkeypatch.setattr(ai_probe, "throttle", lambda uid: None)
    assert c.post("/api/ai/test", json={"provider": "plug_org"}, headers=h).status_code == 200
    assert ai.get_secret(seen[-1], "client_secret") == "cs-1" and ai.get_secret(seen[-1], "api_key") == PLUG_KEY
    assert c.post("/api/ai/test", json={"provider": "plug_org", "base_url": "https://other.example"},
                  headers=h).status_code == 200
    assert ai.get_secret(seen[-1], "client_secret") is None and ai.get_secret(seen[-1], "api_key") is None


# ── [#215] hybrid/privacy extra keys; destination change needs secrets again ──
def _stored_text(ai):
    with open(ai._path(), encoding="utf-8") as f:
        return f.read()


@pytest.mark.parametrize("path", ["/api/ai/config", "/api/ai/settings"])
def test_api_encrypts_extra_keys_under_hybrid_and_privacy(ai, api, path):
    who, roles = api
    c, h, _ = who(roles.ADMIN)
    body = {"hybrid": {"webhook_token": "PLAINVALUE-1", "api_key": "PLAINVALUE-2"},
            "privacy": {"proxy": {"password": "PLAINVALUE-3"}, "client_secret": "PLAINVALUE-4",
                        "redact_secrets": True}}
    r = c.put(path, json=body, headers=h)
    assert r.status_code == 200, r.text
    assert "PLAINVALUE" not in _stored_text(ai)
    cfg = ai.load_config()
    assert ai.get_secret(cfg["hybrid"], "webhook_token") == "PLAINVALUE-1"
    assert ai.get_secret(cfg["privacy"]["proxy"], "password") == "PLAINVALUE-3"
    assert cfg["privacy"]["redact_secrets"] is True
    for resp in (r, c.get(path, headers=h)):
        assert "PLAINVALUE" not in resp.text and "_enc" not in resp.text
    assert r.json()["hybrid"]["webhook_token_set"] is True and r.json()["privacy"]["client_secret_set"] is True
    assert c.put(path, json={"privacy": {"context_lines": 5}}, headers=h).status_code == 200      # giữ nguyên
    assert ai.get_secret(ai.load_config()["privacy"], "client_secret") == "PLAINVALUE-4"


@pytest.mark.parametrize("path", ["/api/ai/config", "/api/ai/settings"])
def test_api_new_destination_needs_the_saved_secret_again(ai, api, monkeypatch, path):
    from api.services import url_guard
    monkeypatch.setattr(url_guard, "check_url", lambda url, kind, **kw: url.strip())     # không DNS
    who, roles = api
    c, h, _ = who(roles.ADMIN)
    old_key = "sk-OLDKEYOLDKEYOLDKEY-1234"
    for sec in ("openai", "openai_compatible"):
        first = {sec: {"api_key": old_key, "base_url": "https://llm.example.com/v1", "model": "m"}}
        assert c.put(path, json=first, headers=h).status_code == 200
        before = _stored_text(ai)
        for moved in ("https://attacker.example/v1", ""):
            r = c.put(path, json={sec: {"base_url": moved}}, headers=h)
            assert r.status_code == 422 and "AI_SECRET_REENTRY" in r.text and old_key not in r.text
            r = c.put(path, json={sec: {"base_url": moved, "api_key": ""}}, headers=h)      # rỗng = giữ khoá cũ
            assert r.status_code == 422
        assert _stored_text(ai) == before                                                   # không ghi gì
        # lưu lại đúng nơi gửi cũ / đổi model: không cần nhập lại
        same = {sec: {"base_url": "https://llm.example.com/v1", "model": "m2"}}
        assert c.put(path, json=same, headers=h).status_code == 200
        assert ai.get_api_key(sec) == old_key
        moved = {sec: {"base_url": "https://other.example/v1", "api_key": "sk-NEWKEYNEWKEYNEWKEY-5678"}}
        assert c.put(path, json=moved, headers=h).status_code == 200
        assert ai.get_api_key(sec) == "sk-NEWKEYNEWKEYNEWKEY-5678"
        cleared = {sec: {"base_url": "https://third.example/v1", "clear_api_key": True}}
        assert c.put(path, json=cleared, headers=h).status_code == 200
        assert ai.get_api_key(sec) is None


@pytest.mark.parametrize("sec,first,moved", [
    ("azure_openai", {"endpoint": "https://a.openai.azure.com", "deployment": "d"},
     {"endpoint": "https://b.openai.azure.com"}),
    ("azure_openai", {"endpoint": "https://a.openai.azure.com", "deployment": "d"}, {"auth_mode": "entra"}),
    ("bedrock", {"region": "us-east-1"}, {"region": "eu-west-1"}),
    ("vertex", {"project": "proj-abc123"}, {"project": "proj-xyz789"}),
])
def test_destination_params_of_builtin_providers(ai, sec, first, moved):
    secret = json.dumps({"type": "service_account", "client_email": "a@b.example",
                         "private_key": "-----BEGIN PRIVATE KEY-----"}) if sec == "vertex" else "k-SAVEDSAVEDSAVED"
    ai.validate_and_save({sec: {**first, "api_key": secret}})
    with pytest.raises(ValueError, match="AI_SECRET_REENTRY"):
        ai.validate_and_save({sec: moved})
    ai.validate_and_save({sec: {**moved, "api_key": secret}})


def test_every_saved_secret_must_be_sent_again_on_a_move(plug, ai):
    ai.validate_and_save({"plug_org": {"api_key": PLUG_KEY, "client_secret": "cs-1", "host": "a.example"}})
    for partial in ({}, {"api_key": PLUG_KEY}, {"client_secret": "cs-1"}):
        with pytest.raises(ValueError, match="AI_SECRET_REENTRY"):
            ai.validate_and_save({"plug_org": {"host": "b.example", **partial}})
    cfg = ai.validate_and_save({"plug_org": {"host": "b.example", "api_key": PLUG_KEY, "clear_client_secret": True}})
    assert ai.get_secret(cfg["plug_org"], "client_secret") is None and ai.get_api_key("plug_org", cfg) == PLUG_KEY
