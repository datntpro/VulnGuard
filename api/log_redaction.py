"""[AI PR-2] Bộ lọc log che key AI + chặn debug SDK ở production.

`install()` bọc LogRecordFactory: MỌI record (mọi logger/handler, kể cả uvicorn) được che message + traceback
NGAY khi tạo, nên key lỡ lọt vào `logger.exception(request)` hay SDK debug-log không ra file/console.
Mẫu: sk-ant-, sk-, sk-or-, ABSK, ksk_, AIza, ghp_/github_pat_, `Bearer …`, `x-api-key: …`, query ?key=…
(kể cả khi tên tham số hoặc dấu "=" bị percent-encode, vd `%6Bey=`, `key%3D` trong path — #208).
"""
import logging
import os
import re
import traceback
from typing import Optional
from urllib.parse import unquote

_installed = False
_BEARER = re.compile(r"(?i)\b(bearer|x-api-key:?|api-key:?|authorization:?)\s+[A-Za-z0-9._~+/=\-]{8,}")
_QS = re.compile(r"(?i)([?&](?:key|api[_-]?key|token|access_token|sig|signature)=)[^&\s'\"]+")
# tên "giống khoá" + dấu : / = (cho phép dict-repr: 'x-api-key': 'abc') → che GIÁ TRỊ
_KEYISH = re.compile(
    r"""(?i)((?<![A-Za-z0-9])(?:x-api-key|api[_-]?key|authorization|access[_-]?key|secret[_-]?key|client[_-]?secret|secret|token|password|passwd)"""
    r"""['"]?\s*[:=]\s*['"]?)([^'"\s,}&)]{6,})""")
# Cặp tên=giá trị có mã hoá. HAI lượt quét bổ sung cho nhau, bỏ lượt nào cũng lộ:
# 1) "tên=" có %XX trong tên, tên được kéo QUA các %XX (`a%26password=`, `!%6Bey=`).
#    Lookbehind: mỗi cụm chỉ có một điểm bắt đầu → quét tuyến tính.
_ENC_NAME = re.compile(r"(?<![\w.\-+%\[\]])([\w.\-+\[\]]*%[0-9A-Fa-f]{2}[\w.\-+%\[\]]*)=")
# 2) tên là đoạn giữa hai dấu ngăn, "=" và dấu ngăn có thể ở dạng %XX (tối đa 3 lớp): uvicorn giải mã path
#    rồi quote lại nên log ra "key%3Dabc".
_DELIM = re.compile(r"""(?i)(=|%(?:25){0,2}3d)|%(?:25){0,2}(?:26|2f|3b|3f)|[&?/;,:{}()<>|#\s'"]""")
_ENC_VALUE = re.compile(r"[^&\s'\"]+")
# giá trị kết thúc bằng từ khoá dẫn tới token kế tiếp ("Bearer x", "secret: 'x'"): các mẫu chạy SAU cần từ khoá
# đó, mà ta vừa che mất → che luôn token kế tiếp
_KEY_NAMES = r"(?:api[_-]?key|authorization|access[_-]?key|secret[_-]?key|client[_-]?secret|secret|token|password|passwd)"
_INTRODUCER = re.compile(r"(?i)(?:\b(?:bearer|x-api-key|api-key|authorization):?|" + _KEY_NAMES + r"[:=])$")
_NEXT_VALUE = re.compile(r"[\s'\"]+[^&\s'\"]+")
_NAME_TAIL = re.compile(r"(?i)" + _KEY_NAMES + r"$")               # dấu : / = nằm SAU chỗ giá trị dừng
_SEPARATED_VALUE = re.compile(r"""['"]?\s*[:=][\s'"]*[^&\s'"]+""")
# token dài ≥40 ký tự: chỉ QUÉT bằng regex tuyến tính, kiểm tra thường+HOA+số trong callback (tránh lookahead bậc hai)
_LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-]{40,}")
MAX_SCAN = 32 * 1024     # trần ký tự quét mỗi record (regex khoá cũ có thể chậm trên chuỗi dài) — phần dư bị cắt
_NO_DEBUG_ENV = ("ANTHROPIC_LOG", "OPENAI_LOG")


def _entropy_cb(m) -> str:
    t = m.group(0)
    return "[REDACTED-KEY]" if (any(c.isdigit() for c in t) and any(c.islower() for c in t)
                                 and any(c.isupper() for c in t)) else t


def _is_secret_name(name: str) -> bool:
    """Giải mã tên (tối đa 3 lớp) rồi hỏi đúng các mẫu dùng cho tên viết thường:
    cả chuỗi, và riêng đoạn sau dấu ngăn cuối."""
    for _ in range(3):
        name = unquote(name)
    for candidate in (name, re.split(r"[/;&?=]", name)[-1]):
        probe = f"?{candidate.rstrip(']')}=xxxxxxxx"
        if _QS.search(probe) or _KEYISH.search(probe):
            return True
    return False


def _introduced(text: str, tail: int, end: int):
    """Token được dẫn bởi từ khoá ở cuối đoạn text[tail:end], hoặc None."""
    if _INTRODUCER.search(text, tail, end):
        return _NEXT_VALUE.match(text, end)
    return _SEPARATED_VALUE.match(text, end) if _NAME_TAIL.search(text, tail, end) else None


def _redact_values(text: str, value_starts) -> str:
    """Che giá trị bắt đầu tại từng vị trí (tăng dần). Giá trị kéo tới "&"/khoảng trắng/nháy,
    nên trong path là che cả phần còn lại."""
    out, pos = [], 0
    for at in value_starts:
        value = _ENC_VALUE.match(text, at) if at >= pos else None
        if value:
            end = value.end()
            while following := _introduced(text, max(at, end - 20), end):
                end = following.end()
            out += [text[pos:at], "[REDACTED]"]
            pos = end
    return "".join(out) + text[pos:]


def _encoded_name_values(text: str):
    return (m.end() for m in _ENC_NAME.finditer(text) if _is_secret_name(m.group(1)))


def _delimited_values(text: str):
    start, before = 0, ""
    for m in _DELIM.finditer(text):
        name, prev, start, before = text[start:m.start()], before, m.end(), m.group(0)
        equals = m.group(1)
        if not equals or not name:
            continue
        # "tên=" viết thường chỉ xét khi đứng sau dấu ngăn kiểu URL (kể cả dạng %XX); còn lại _QS/_KEYISH lo
        if equals == "=" and "%" not in name and prev[:1] not in ("%", "/", ";", "?", "&", "="):
            continue
        if _is_secret_name(name):
            yield m.end()


def _mask_encoded_pairs(text: str) -> str:
    text = _redact_values(text, _encoded_name_values(text))
    return _redact_values(text, _delimited_values(text))


def mask(text: str) -> str:
    """Che secret trong một chuỗi log (giữ URL/PII — chỉ che khoá)."""
    if not text or not isinstance(text, str):
        return text
    from scanner import cloud_ai
    if len(text) > MAX_SCAN:   # che phần đầu rồi cắt: dòng log khổng lồ không được làm nghẽn logging
        return mask(text[:MAX_SCAN]) + f"…[truncated {len(text) - MAX_SCAN} chars]"
    for pat in cloud_ai._SECRET_PATTERNS:
        text = pat.sub("[REDACTED-KEY]", text)
    text = _mask_encoded_pairs(text)
    text = _BEARER.sub(lambda m: m.group(1) + " [REDACTED]", text)
    text = _KEYISH.sub(lambda m: m.group(1) + "[REDACTED]", text)
    text = _LONG_TOKEN.sub(_entropy_cb, text)
    return _QS.sub(lambda m: m.group(1) + "[REDACTED]", text)


class SecretMaskFilter(logging.Filter):
    """Dùng được như filter của handler/logger (cùng logic với factory)."""
    def filter(self, record: logging.LogRecord) -> bool:
        _scrub(record)
        return True


_SCALARS = (str, int, float, type(None))


def _mask_parts(record: logging.LogRecord, full: str):
    """Che từng phần tử, GIỮ tuple args: formatter như AccessFormatter của uvicorn tự tách `record.args`.

    Trả (msg, args) chỉ khi dòng ghép lại đúng bằng dòng che cả câu (`full`) — secret nằm vắt qua msg/args
    (vd "Authorization: %s") hoặc args là object lạ → None, caller gộp thành một chuỗi.
    """
    args = record.args
    if not (isinstance(args, tuple) and args and isinstance(record.msg, str)
            and all(isinstance(a, _SCALARS) for a in args)):
        return None
    msg = mask(record.msg)
    args = tuple(mask(a) if isinstance(a, str) else a for a in args)
    try:
        return (msg, args) if msg % args == full else None
    except Exception:
        return None


_ACCESS_FMT = '%s - "%s %s HTTP/%s" %d'     # đúng chuỗi uvicorn dùng
_routes = None


def set_routes(routes) -> None:
    """`app.router.routes` (giữ tham chiếu sống, router thêm sau vẫn thấy) để access log còn route template."""
    global _routes
    _routes = routes


def _route_template(path: str) -> Optional[str]:
    """"/api/x/abc?q=1" → "/api/x/{id}"; None nếu không route nào khớp."""
    if _routes is None:
        return None
    try:
        from fastapi.routing import iter_route_contexts
        # uvicorn log `quote(scope["path"])`; unquote một lần trả lại đúng path mà router đã khớp
        plain = unquote(path.partition("?")[0])
        for route in iter_route_contexts(_routes):
            regex = getattr(route, "path_regex", None)
            if regex is not None and regex.match(plain):
                return route.path_format
    except Exception:      # logging không được hỏng vì bảng route
        return None
    return None


def _is_access(record: logging.LogRecord) -> bool:
    return (record.name == "uvicorn.access" and isinstance(record.args, tuple) and len(record.args) == 5
            and isinstance(record.args[2], str))


def _keep_template(path: str, args: tuple) -> tuple:
    """Phần path (không tính query) bị che → thay bằng route template, giữ query đã che."""
    masked_path, sep, query = args[2].partition("?")
    if masked_path == path.partition("?")[0]:
        return args
    template = _route_template(path)
    return args if template is None else (*args[:2], template + sep + query, *args[3:])


def _drop_access_path(record: logging.LogRecord) -> None:
    """Không gộp được (AccessFormatter cần đủ 5 phần tử) mà che từng phần chưa đủ → bỏ hẳn path."""
    client, method, path, version, status = record.args
    args = (mask(str(client)), mask(str(method)), _route_template(path) or "[REDACTED]",
            mask(str(version)), status)
    msg = mask(str(record.msg))
    try:      # che msg có thể nuốt mất %s, hoặc secret nằm sẵn trong msg vẫn lộ → dùng chuỗi chuẩn
        line = msg % args
        if mask(line) != line:
            msg = _ACCESS_FMT
    except Exception:
        msg = _ACCESS_FMT
    record.msg, record.args = msg, args


def _scrub(record: logging.LogRecord) -> None:
    try:
        full = mask(record.getMessage())
    except Exception:
        full = mask(str(record.msg))
    parts = _mask_parts(record, full)
    if parts:
        msg, args = parts
        if _is_access(record):
            args = _keep_template(record.args[2], args)
        record.msg, record.args = msg, args
    elif _is_access(record):
        _drop_access_path(record)
    else:
        record.msg, record.args = full, None
    if record.exc_info and not getattr(record, "_vg_scrubbed", False):
        et, ev, tb = record.exc_info
        record.exc_text = mask("".join(traceback.format_exception(et, ev, tb)).rstrip("\n"))
    elif record.exc_text:
        record.exc_text = mask(record.exc_text)
    if record.stack_info:
        record.stack_info = mask(record.stack_info)
    record._vg_scrubbed = True


def install() -> None:
    global _installed
    if _installed:
        return
    base = logging.getLogRecordFactory()

    def factory(*a, **kw):
        rec = base(*a, **kw)
        _scrub(rec)
        return rec

    logging.setLogRecordFactory(factory)
    _installed = True


def check_sdk_debug_env(app_env: str) -> None:
    """Production: từ chối khởi động nếu SDK ở chế độ debug (header Authorization có thể vào log)."""
    if (app_env or "").lower() != "production":
        return
    bad = [k for k in _NO_DEBUG_ENV if (os.environ.get(k) or "").strip().lower() == "debug"]
    if bad:
        raise RuntimeError(f"Từ chối khởi động ở production: {', '.join(bad)}=debug có thể ghi key vào log. "
                           "Bỏ biến này.")
