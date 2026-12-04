"""[OC-3] Registry các cloud AI provider.

Mỗi entry: `name`, `family_fn(section) -> (model, family)`, `client_builder(cfg, http_client) -> (client, model, family)`,
`user_allowed` (user được tự lưu key của provider này). Provider dựng sẵn đăng ký lúc import, theo thứ tự cũ; đăng ký
trùng tên → lỗi (không ghi đè được); sau `freeze()` không đăng ký thêm được.
OC-6 gọi `freeze()` lúc khởi động (sau khi nạp plugin); trước đó chưa nơi nào gọi.

Code dựng client của provider dựng sẵn vẫn nằm trong `llm_resolver` (nơi duy nhất được dựng client / giải mã secret);
ở đây chỉ trỏ tới theo tên hàm, import trễ.

Các đường lưu cấu hình / credential gọi `names()` / `user_names()` ở MỖI lần dùng (không chụp tuple lúc import), nên
nhận cả provider của plugin. Tên provider là khoá section trong ai_config.json và giá trị cột `ai_credentials.provider`
(không có ràng buộc DB theo danh sách); gỡ plugin → hàng/section còn đó nhưng resolver từ chối.
Trường bí mật của một section = `secret_fields` của provider + tên trông như bí mật (`is_secret_name`); ai_config mã hoá
chúng thành `<field>_enc` và không bao giờ trả ra.
"""
from __future__ import annotations

import re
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
    secret_fields: Tuple[str, ...] = ()   # ngoài "api_key" (luôn là bí mật)


_REGISTRY: Dict[str, ProviderEntry] = {}   # dict giữ thứ tự đăng ký
_frozen = False

_NAME_RE = re.compile(r"[a-z][a-z0-9_-]{0,29}")       # 30 = độ dài cột ai_credentials.provider
# Khoá cấp cao nhất khác của ai_config.json / body PUT /api/ai/settings: không được dùng làm tên section provider
_RESERVED_NAMES = frozenset({"provider", "mode", "hybrid", "policy", "privacy", "migrations", "org_credential_id",
                             "probe", "ollama", "advanced", "policy_public", "status", "providers_available"})

# Nhận diện theo tên (đã bỏ ký tự phân cách, viết thường) — thà che thừa còn hơn lộ
_SECRET_NAME = re.compile(r"secret|passw|passphrase|credential|privatekey|authorization|cookie|connectionstring"
                          r"|serviceaccountjson|(?:key|token)(?:value|string|json|b64|[0-9]+)?$"
                          r"|(?:keys|pwd|auth|bearer|dsn|(?:access|refresh|api|auth|bearer)tokens)$")
_NOT_SECRET_NAMES = frozenset({"identitytokenfile"})    # đường dẫn tới file token, không phải token


def is_secret_name(name: Any) -> bool:
    flat = re.sub(r"[^a-z0-9]", "", str(name).lower())
    return flat not in _NOT_SECRET_NAMES and bool(_SECRET_NAME.search(flat))


def secret_fields(name: Any) -> frozenset:
    """Tên trường bí mật khai báo tường minh của một section provider."""
    entry = get(name)
    return frozenset(("api_key",) + (entry.secret_fields if entry else ()))


def register_provider(name: str, *, family_fn: FamilyFn, client_builder: ClientBuilder,
                      user_allowed: bool = False, secret_fields: Sequence[str] = ()) -> None:
    if _frozen:
        raise RuntimeError("AI provider registry đã khoá, không đăng ký thêm được")
    if (not isinstance(name, str) or not _NAME_RE.fullmatch(name) or name in _RESERVED_NAMES
            or name.endswith(("_enc", "_set", "_hint"))):       # hậu tố có nghĩa riêng trong ai_config.json
        raise ValueError("tên AI provider không hợp lệ")
    if name in _REGISTRY:
        raise ValueError(f"AI provider đã tồn tại: {name}")
    if isinstance(secret_fields, str) or not all(isinstance(f, str) and f for f in secret_fields):
        raise ValueError("secret_fields phải là danh sách tên trường")
    _REGISTRY[name] = ProviderEntry(name, family_fn, client_builder, user_allowed, tuple(secret_fields))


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


# Bí mật chuẩn của provider dựng sẵn nằm ở "api_key"; đây là các tên khác người ta có thể gửi vào section
_BUILTIN_SECRET_FIELDS = {
    "bedrock": ("aws_access_key_id", "aws_secret_access_key", "aws_session_token"),
    "azure_openai": ("client_secret",),
    "vertex": ("service_account_json",),
}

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
    register_provider(_name, family_fn=_family, client_builder=_resolver_builder(_builder_name), user_allowed=_user,
                      secret_fields=_BUILTIN_SECRET_FIELDS.get(_name, ()))
