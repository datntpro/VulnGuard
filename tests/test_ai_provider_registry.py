"""[OC-3] AI provider registry: không cài plugin → bề mặt cũ y nguyên; provider đăng ký thêm được định tuyến."""
import importlib
import os

import pytest

from api.services import ai_providers

# Literal tại f12e343
RESOLVER_ORDER = ("anthropic", "bedrock", "openai", "openrouter", "azure_openai", "gemini", "vertex", "openai_compatible")
MODEL_ORDER = ("anthropic", "bedrock", "openai", "azure_openai", "gemini", "vertex", "openrouter", "openai_compatible")
USER_ORDER = ("anthropic", "bedrock", "openai", "openrouter", "azure_openai", "gemini")
DEFAULT_FAMILY = {
    "anthropic": ("claude-opus-5-5", "anthropic_first"),
    "bedrock": ("anthropic.claude-opus-5-5", "bedrock"),
    "openai": ("gpt-4o", "openai"),
    "openrouter": ("anthropic/claude-3.5-sonnet", "openai"),
    "azure_openai": ("", "openai"),
    "gemini": ("gemini-2.5-flash", "openai"),
    "vertex": ("google/gemini-2.5-flash", "openai"),
    "openai_compatible": ("", "openai"),
}
BEDROCK_KEY = "ABSKQmVkcm9ja0FQSUtleS1zZWNyZXQtdmFsdWUtMTIzNDU2Nzg5MA"


@pytest.fixture
def registry(monkeypatch):
    """Bản sao registry cho test đăng ký thêm — không rò sang test khác."""
    monkeypatch.setattr(ai_providers, "_REGISTRY", dict(ai_providers._REGISTRY))
    monkeypatch.setattr(ai_providers, "_frozen", False)
    return ai_providers


@pytest.fixture
def ai_cfg(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_CONFIG_FILE", str(tmp_path / "ai.json"))
    from api.services import ai_config
    importlib.reload(ai_config)
    return ai_config


def test_provider_lists_equal_old_literals():
    from api import ai_cred_models
    from api.routes import ai_credentials
    from api.services import ai_config
    assert ai_cred_models.provider_names() == MODEL_ORDER
    assert ai_providers.user_names() == USER_ORDER
    assert ai_providers.names() == RESOLVER_ORDER
    assert ai_config._keyed_sections() == ai_config._KEYED_SECTIONS      # không plugin: đúng 8 section như cũ
    assert set(ai_config._KEYED_SECTIONS) == set(RESOLVER_ORDER)
    # routes/ai_credentials tra hai bảng này theo provider user được phép
    assert set(ai_credentials._AUTH_MODE) == set(ai_credentials._DEFAULT_MODEL) == set(USER_ORDER)


@pytest.mark.parametrize("provider", RESOLVER_ORDER)
def test_model_family_unchanged_with_and_without_model(provider):
    from api.services.llm_resolver import _model_family
    model, family = DEFAULT_FAMILY[provider]
    assert _model_family(provider, {}) == (model, family)
    assert _model_family(provider, {"model": ""}) == (model, family)
    assert _model_family(provider, {"model": "m-1"}) == ("m-1", family)
    if provider == "azure_openai":
        assert _model_family(provider, {"model": "m-1", "deployment": "dep"}) == ("dep", "openai")


def test_model_family_unknown_provider_keeps_old_fallback():
    from api.services.llm_resolver import _model_family
    assert _model_family("nope", {}) == ("claude-opus-5-5", "anthropic_first")


@pytest.mark.parametrize("provider,lib", [(p, "httpx" if DEFAULT_FAMILY[p][1] == "openai" else "httpx2")
                                          for p in RESOLVER_ORDER])
def test_sdk_http_library_unchanged(provider, lib, monkeypatch):
    from api.services import llm_resolver, url_guard
    seen = []
    monkeypatch.setattr(url_guard, "plain_async_client", lambda lib="httpx", **kw: seen.append(lib))
    monkeypatch.setattr(url_guard, "guarded_async_client", lambda kind="cloud", **kw: seen.append(kw["lib"]))
    llm_resolver._sdk_http_client({"provider": provider, provider: {}}, 10.0)
    assert seen == [lib]


def test_unregistered_provider_is_refused(ai_cfg):
    from api.services import llm_resolver as lr
    for route in (lr.cloud_route_for({"provider": "fake", "fake": {}}),
                  lr.cloud_route_for({"provider": None}),
                  lr.ephemeral_route("fake", "api_key", {}, "k" * 16, "u1")):
        assert isinstance(route, lr.Refuse) and route.code == lr.AI_BAD_PROVIDER
        with pytest.raises(lr.RouteRefused):
            lr.open_client(route)
    with pytest.raises(lr.RouteRefused) as e:
        lr._build_cloud_client({"provider": "fake", "fake": {}})
    assert e.value.code == lr.AI_BAD_PROVIDER


def test_registered_provider_gets_routed(registry):
    from api.services import llm_resolver as lr
    seen = []

    def build(cfg, http_client):
        seen.append((cfg, http_client))
        return "client", "ignored", "openai"

    registry.register_provider("fake", family_fn=lambda sec: (sec.get("model") or "fake-1", "openai"),
                               client_builder=build)
    route = lr.cloud_route_for({"provider": "fake", "fake": {}})
    assert isinstance(route, lr.Cloud) and (route.provider, route.model, route.family) == ("fake", "fake-1", "openai")
    assert lr.open_client(route) == ("client", "fake-1", "openai")
    (cfg, http_client), = seen
    assert cfg == {"provider": "fake", "fake": {}}
    assert type(http_client).__module__.split(".")[0] == "httpx"   # family openai → httpx như provider dựng sẵn
    assert isinstance(lr.ephemeral_route("fake", "api_key", {}, "k" * 16, "u1"), lr.Cloud)


@pytest.mark.parametrize("name", RESOLVER_ORDER)
def test_builtin_cannot_be_overridden(registry, name):
    before = registry.get(name)
    with pytest.raises(ValueError):
        registry.register_provider(name, family_fn=lambda s: ("x", "openai"), client_builder=lambda c, h: None,
                                   user_allowed=True)
    assert registry.get(name) is before


def test_duplicate_and_frozen_registry_reject(registry):
    kw = dict(family_fn=lambda s: ("x", "openai"), client_builder=lambda c, h: None)
    registry.register_provider("fake", **kw)
    with pytest.raises(ValueError):
        registry.register_provider("fake", **kw)
    registry.freeze()
    with pytest.raises(RuntimeError):
        registry.register_provider("other", **kw)
    assert registry.get("other") is None


def test_secret_is_decrypted_only_inside_builder(ai_cfg, monkeypatch):
    monkeypatch.delenv("AWS_BEARER_TOKEN_BEDROCK", raising=False)
    cfg = ai_cfg.validate_and_save({"provider": "bedrock", "mode": "cloud_only",
                                    "bedrock": {"auth_mode": "bedrock_api_key", "api_key": BEDROCK_KEY,
                                                "region": "us-east-1"}})
    assert BEDROCK_KEY not in repr(cfg)
    calls = []
    real = ai_cfg.decrypt_secret
    monkeypatch.setattr(ai_cfg, "decrypt_secret", lambda enc: calls.append(enc) or real(enc))
    from api.services.llm_resolver import LLMContext, open_client, resolve
    route = resolve(LLMContext(feature="test"))
    assert BEDROCK_KEY not in repr(route) and BEDROCK_KEY not in repr(vars(route))
    assert calls == []                       # định tuyến qua registry không giải mã
    before = dict(os.environ)
    client, _model, kind = open_client(route)
    assert kind == "bedrock" and len(calls) == 1
    assert dict(os.environ) == before
    assert "AWS_BEARER_TOKEN_BEDROCK" not in os.environ
    assert BEDROCK_KEY not in os.environ.values()
    assert getattr(client, "api_key", None) == BEDROCK_KEY


@pytest.mark.parametrize("name", ["policy", "privacy", "hybrid", "mode", "provider", "migrations", "probe",
                                  "org_credential_id", "ollama", "status", "", "A", "a:b", "x" * 31, "a b", None,
                                  "x_enc", "token_set", "key_hint"])
def test_provider_name_cannot_clash_with_config_or_column(registry, name):
    with pytest.raises(ValueError):
        registry.register_provider(name, family_fn=lambda s: ("x", "openai"), client_builder=lambda c, h: None)
    assert registry.names() == RESOLVER_ORDER


def test_late_registered_provider_is_listed_per_call(registry, ai_cfg):
    from api import ai_cred_models
    registry.register_provider("fake", family_fn=lambda s: ("x", "openai"), client_builder=lambda c, h: None,
                               user_allowed=True)
    assert registry.names() == RESOLVER_ORDER + ("fake",)
    assert ai_cred_models.provider_names() == MODEL_ORDER + ("fake",)
    assert registry.user_names() == USER_ORDER + ("fake",)


@pytest.mark.parametrize("name,secret", [
    ("api_key", True), ("apiKey", True), ("x-api-key", True), ("token", True), ("access_token", True),
    ("client_secret", True), ("password", True), ("passwd", True), ("private_key", True), ("Authorization", True),
    ("aws_secret_access_key", True), ("service_account_json", True), ("api_key_2", True),
    ("model", False), ("base_url", False), ("region", False), ("auth_mode", False), ("identity_token_file", False),
    ("tenant_id", False), ("client_id", False), ("service_account_id", False), ("federation_rule_id", False),
    ("deployment", False), ("api_version", False), ("endpoint", False), ("project", False), ("location", False),
    ("aws_profile", False), ("max_tokens", False),
])
def test_secret_name_match(name, secret):
    assert ai_providers.is_secret_name(name) is secret
