"""[OC-3] Registry các cloud AI provider.

Mỗi entry: `name`, `family_fn(section) -> (model, family)`, `client_builder(cfg, http_client) -> (client, model, family)`,
`user_allowed` (user được tự lưu key của provider này). Provider dựng sẵn đăng ký lúc import, theo thứ tự cũ; đăng ký
trùng tên → lỗi (không ghi đè được); sau `freeze()` không đăng ký thêm được.
OC-6 gọi `freeze()` lúc khởi động (sau khi nạp plugin); trước đó chưa nơi nào gọi.

Code dựng client của provider dựng sẵn vẫn nằm trong `llm_resolver` (nơi duy nhất được dựng client / giải mã secret);
ở đây chỉ trỏ tới theo tên hàm, import trễ.

Các tuple `PROVIDERS` / `USER_PROVIDERS` ở ai_config, ai_cred_models, routes/ai_credentials được chụp lúc import:
provider đăng ký sau đó được resolver định tuyến nhưng chưa được các đường lưu cấu hình / credential nhận.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Sequence, Tuple

FamilyFn = Callable[[Dict[str, Any]], Tuple[str, str]]
ClientBuilder = Callable[[Dict[str, Any], Any], Tuple[Any, str, str]]


@dataclass(frozen=True)
class ProviderEntry:
    name: str
    family_fn: FamilyFn
    client_builder: ClientBuilder
    user_allowed: bool = False


_REGISTRY: Dict[str, ProviderEntry] = {}   # dict giữ thứ tự đăng ký
_frozen = False


def register_provider(name: str, *, family_fn: FamilyFn, client_builder: ClientBuilder,
                      user_allowed: bool = False) -> None:
    if _frozen:
        raise RuntimeError("AI provider registry đã khoá, không đăng ký thêm được")
    if name in _REGISTRY:
        raise ValueError(f"AI provider đã tồn tại: {name}")
    _REGISTRY[name] = ProviderEntry(name, family_fn, client_builder, user_allowed)


def freeze() -> None:
    global _frozen
    _frozen = True


def get(name: Any) -> Optional[ProviderEntry]:
    return _REGISTRY.get(name) if isinstance(name, str) else None


def names(order: Sequence[str] = ()) -> Tuple[str, ...]:
    """Tên provider theo thứ tự đăng ký; `order` (nếu có) xếp các tên đó lên trước, đúng thứ tự đưa vào."""
    first = tuple(n for n in order if n in _REGISTRY)
    return first + tuple(n for n in _REGISTRY if n not in first)


def user_names() -> Tuple[str, ...]:
    return tuple(n for n, e in _REGISTRY.items() if e.user_allowed)


# ── provider dựng sẵn ────────────────────────────────────
def anthropic_family(sec: Dict[str, Any]) -> Tuple[str, str]:
    return sec.get("model") or "claude-opus-5-5", "anthropic_first"


def _bedrock_family(sec):
    return sec.get("model") or "anthropic.claude-opus-5-5", "bedrock"


def _openai_family(sec):
    return sec.get("model") or "gpt-4o", "openai"


def _openrouter_family(sec):
    from api.services.ai_config import DEFAULT_OPENROUTER_MODEL
    return sec.get("model") or DEFAULT_OPENROUTER_MODEL, "openai"


def _azure_family(sec):     # [PR-6] "model" của lời gọi = tên deployment
    return sec.get("deployment") or sec.get("model") or "", "openai"


def _gemini_family(sec):
    from api.services.ai_provider_params import DEFAULT_GEMINI_MODEL
    return sec.get("model") or DEFAULT_GEMINI_MODEL, "openai"


def _vertex_family(sec):
    from api.services.ai_provider_params import DEFAULT_VERTEX_MODEL
    return sec.get("model") or DEFAULT_VERTEX_MODEL, "openai"


def _compatible_family(sec):
    return sec.get("model") or "", "openai"


def _resolver_builder(fn_name: str) -> ClientBuilder:
    def build(cfg, http_client):
        from api.services import llm_resolver
        return getattr(llm_resolver, fn_name)(cfg, http_client)
    return build


for _name, _family, _builder_name, _user in (
    ("anthropic", anthropic_family, "_build_anthropic_client", True),
    ("bedrock", _bedrock_family, "_build_bedrock_client", True),
    ("openai", _openai_family, "_build_openai_client", True),
    ("openrouter", _openrouter_family, "_build_openai_client", True),
    ("azure_openai", _azure_family, "_build_extended_openai_client", True),
    ("gemini", _gemini_family, "_build_extended_openai_client", True),
    ("vertex", _vertex_family, "_build_extended_openai_client", False),          # SA JSON: chỉ ADMIN
    ("openai_compatible", _compatible_family, "_build_extended_openai_client", False),   # base_url tuỳ chỉnh: ADMIN (D4)
):
    register_provider(_name, family_fn=_family, client_builder=_resolver_builder(_builder_name), user_allowed=_user)
