"""#189: bộ lọc che log không được làm hỏng AccessFormatter của uvicorn (nó tự tách record.args)."""
import copy
import io
import logging
import logging.config
from urllib.parse import quote, unquote

import pytest
from fastapi import APIRouter, FastAPI
from uvicorn.config import LOGGING_CONFIG

from api import log_redaction

SECRET = "sk-ant-api03-" + "A1b2C3d4E5" * 4
ACCESS_FMT = '%s - "%s %s HTTP/%s" %d'     # đúng chuỗi uvicorn dùng trong protocols/http/*
_NAMES = ("uvicorn", "uvicorn.error", "uvicorn.access")


@pytest.fixture
def uvicorn_logs(monkeypatch, capsys):
    """dictConfig bằng LOGGING_CONFIG thật + install(); trả lại cấu hình logging cũ sau test."""
    saved = {n: (lg.handlers[:], lg.level, lg.propagate, lg.disabled)
             for n in _NAMES for lg in [logging.getLogger(n)]}
    factory, installed = logging.getLogRecordFactory(), log_redaction._installed
    monkeypatch.setattr(logging, "raiseExceptions", True)
    monkeypatch.setattr(log_redaction, "_routes", None)   # api.main (test khác import) đăng ký route thật
    out = io.StringIO()
    try:
        logging.config.dictConfig(copy.deepcopy(LOGGING_CONFIG))
        for name in ("uvicorn", "uvicorn.access"):
            for h in logging.getLogger(name).handlers:
                h.setStream(out)
        log_redaction._installed = False
        log_redaction.install()

        def read() -> str:
            # "--- Logging error ---" được logging in thẳng ra sys.stderr, không qua handler
            return out.getvalue() + capsys.readouterr().err
        yield read
    finally:
        logging.setLogRecordFactory(factory)
        log_redaction._installed = installed
        for name, (handlers, level, propagate, disabled) in saved.items():
            lg = logging.getLogger(name)
            lg.handlers[:], lg.propagate, lg.disabled = handlers, propagate, disabled
            lg.setLevel(level)


def _access(path, status=200, method="GET", client="127.0.0.1:5000"):
    logging.getLogger("uvicorn.access").info(ACCESS_FMT, client, method, path, "1.1", status)


@pytest.mark.parametrize("path,secret", [
    (f"/x?key={SECRET}", SECRET),
    ("/x?a=1&token=opaque-value-1", "opaque-value-1"),
    ("/x/" + "Cd2Ef3Gh4" * 6, "Cd2Ef3Gh4" * 6),
])
def test_access_log_masked_without_logging_error(uvicorn_logs, path, secret):
    _access(path, status=404)
    text = uvicorn_logs()
    assert "Logging error" not in text
    assert secret not in text
    assert "REDACTED" in text and '127.0.0.1:5000 - "GET /x' in text
    assert "404 Not Found" in text


def test_access_record_keeps_args_and_scrub_is_idempotent(uvicorn_logs):
    rec = logging.getLogger("uvicorn.access").makeRecord(
        "uvicorn.access", logging.INFO, __file__, 1, ACCESS_FMT,
        ("c", "GET", f"/x?key={SECRET}", "1.1", 200), None)
    once = rec.args
    assert len(once) == 5 and once[4] == 200 and SECRET not in once[2]
    log_redaction.SecretMaskFilter().filter(rec)
    assert rec.args == once and rec.msg == ACCESS_FMT


def test_access_cross_argument_match_drops_path_only(uvicorn_logs):
    # method "Bearer" + path: chỉ lộ ra khi ghép cả dòng → vẫn phải giữ 5 phần tử cho formatter
    _access("/opaquevalue123", method="Bearer")
    text = uvicorn_logs()
    assert "Logging error" not in text
    assert "opaquevalue123" not in text
    assert "[REDACTED]" in text and "200 OK" in text


@pytest.mark.parametrize("msg,args,secret", [
    ("Authorization: %s", ("opaque-value-123",), "opaque-value-123"),
    ("password=%s done", ("hunter2hunter2",), "hunter2hunter2"),
    ("GET /x?key=%s", ("opaque-value-123",), "opaque-value-123"),
    ("err %s", (ValueError(SECRET),), SECRET),
    ("cfg %(k)s", ({"k": SECRET},), SECRET),
    ("broken %d", (SECRET,), SECRET),
])
def test_secret_split_between_msg_and_args_still_masked(uvicorn_logs, msg, args, secret):
    rec = logging.getLogger("vg.test").makeRecord("vg.test", logging.INFO, __file__, 1, msg, args, None)
    assert secret not in rec.getMessage()
    assert secret not in str(rec.msg) + str(rec.args)


def test_uvicorn_error_logger_with_args(uvicorn_logs):
    # dòng log WebSocket của uvicorn: logger "uvicorn.error", args là tuple
    logging.getLogger("uvicorn.error").info('%s - "WebSocket %s" [accepted]', "c:1", f"/ws?token={SECRET}")
    text = uvicorn_logs()
    assert "Logging error" not in text and SECRET not in text
    assert 'WebSocket /ws?token=[REDACTED]' in text


# ── #208: tên tham số percent-encode, nhánh fallback, route template ────

@pytest.mark.parametrize("name", [
    "%6Bey", "%6bEy", "%256Bey", "%25256Bey", "access%5Ftoken", "ACCESS%5fTOKEN", "access%255Ftoken",
    "%61pi%2Dkey", "client%5Fsecret", "%70assword", "user%5Bpassword%5D", "si%67nature",
])
@pytest.mark.parametrize("template", ["/x?{}={}", "/x?a=1&{}={}", "{}={}&a=1", "/x?a%20=/y?{}={}"])
def test_encoded_secret_names_masked(uvicorn_logs, name, template):
    line = template.format(name, "opaque-value-1")
    assert "opaque-value-1" not in log_redaction.mask(line)
    assert f"{name}=[REDACTED]" in log_redaction.mask(line)
    _access(line)
    text = uvicorn_logs()
    assert "Logging error" not in text and "opaque-value-1" not in text


# 8 đường dẫn client gửi trong lần verify; uvicorn log quote(unquote(path)) nên "=" thành %3D
@pytest.mark.parametrize("sent", [
    "/x/%6Bey={}", "/x/key={}", "/x/access%5Ftoken={}", "/x/si%67={}", "/x;%6Bey={}", "/x/%256Bey={}",
    "/x/access_token={}", "/api/scans/%6Bey={}/report",
])
def test_secret_in_path_segment_masked(uvicorn_logs, sent):
    logged = quote(unquote(sent.format("opaque-value-1")))
    assert "%3D" in logged
    _access(logged)
    logging.getLogger("uvicorn.error").info('%s - "WebSocket %s" [accepted]', "c:1", logged)
    text = uvicorn_logs()
    assert "Logging error" not in text and "opaque-value-1" not in text
    assert text.count("%3D[REDACTED]") == 2


def test_secret_in_path_segment_keeps_route_template(uvicorn_logs, routes):
    _access(quote("/api/x/key=opaque-value-1"))
    text = uvicorn_logs()
    assert "opaque-value-1" not in text and '"GET /api/x/{item_id} HTTP/1.1"' in text


@pytest.mark.parametrize("line", [
    "/x?%6Bey%3Dopaque-value-1", "/x%3Fkey%3Dopaque-value-1", "/x/key%253dopaque-value-1",
    "/x/a%3D1%26token%3Dopaque-value-1", "/x/key%3Dab%3Dopaque-value-1", "/x/key%3Dab/opaque-value-1",
    "/x?%%36Bey=opaque-value-1", "ke%%37%39=opaque-value-1",
])
def test_encoded_delimiters_masked(line):
    out = log_redaction.mask(line)
    assert "opaque-value-1" not in out and "[REDACTED]" in out
    assert log_redaction.mask(out) == out


@pytest.mark.parametrize("text", [
    "/x/sort_key%3Dname", "/x/monkey%3Dbanana/y", "/x/a%3Db%2Fc", "/x/key/%3Dplain",
    "/x?%71=hello", "/x?sort%5Forder=name&page=2", "/x?mon%6Bey=banana", "100%25=full", "/x?a%3D=1",
])
def test_encoded_harmless_names_kept(text):
    assert log_redaction.mask(text) == text


@pytest.mark.parametrize("msg", [ACCESS_FMT, "%s Authorization: opaque-in-msg-1 %s %s %s %d",
                                 "%s ?key=%s %s %s %d"])
def test_access_fallback_masks_msg(uvicorn_logs, msg):
    rec = logging.getLogger("uvicorn.access").makeRecord(
        "uvicorn.access", logging.INFO, __file__, 1, msg,
        ("c", "Bearer", "/opaquevalue123", "1.1", 200), None)
    line = rec.msg % rec.args
    assert "opaquevalue123" not in line and "opaque-in-msg-1" not in line
    assert len(rec.args) == 5 and rec.args[4] == 200


@pytest.fixture
def routes(monkeypatch):
    app = FastAPI()
    sub = APIRouter(prefix="/api/x")

    @sub.get("/{item_id}")
    def item(item_id: str):
        return {}

    app.include_router(sub)
    monkeypatch.setattr(log_redaction, "_routes", app.router.routes)


@pytest.mark.parametrize("query,shown", [("", ""), ("?a=1&%6Bey=opaque-value-1", "?a=1&%6Bey=[REDACTED]")])
def test_redacted_path_keeps_route_template(uvicorn_logs, routes, query, shown):
    secret = "Cd2Ef3Gh4" * 6
    _access(f"/api/x/{secret}{query}")
    text = uvicorn_logs()
    assert secret not in text and "opaque-value-1" not in text
    assert f'"GET /api/x/{{item_id}}{shown} HTTP/1.1" 200' in text


def test_fallback_keeps_route_template(uvicorn_logs, routes):
    _access("/api/x/opaquevalue123", method="Bearer")
    text = uvicorn_logs()
    assert "opaquevalue123" not in text and "/api/x/{item_id}" in text


def test_clean_path_and_unknown_path_unchanged(uvicorn_logs, routes):
    _access("/api/x/42?token=opaque-value-1")
    _access("/nowhere/" + "Cd2Ef3Gh4" * 6)
    text = uvicorn_logs()
    assert "/api/x/42?token=[REDACTED]" in text and "/nowhere/[REDACTED-KEY]" in text


def test_app_registers_its_routes():
    from api.main import app

    assert log_redaction._routes is app.router.routes
    assert log_redaction._route_template("/api/scans/abc/report") == "/api/scans/{scan_id}/report"


# ── #208: bảng hồi quy cố định — cả query/form lẫn path, qua đúng AccessFormatter ──

# 19 ca tên mã hoá của lần verify đầu: 14 query + 5 form body
_QUERY_NAMES = ["%6Bey", "%6bEY", "ke%79", "access%5Ftoken", "ACCESS%5ftoken", "%256Bey", "access%255Ftoken",
                "%25256Bey", "%6B%65%79", "si%67", "%61pi%2Dkey", "user%5Bpassword%5D", "%2561ccess%255ftoken"]
_ENCODED_19 = ([f"/x?{n}={{}}" for n in _QUERY_NAMES] + ["/x?x=1;%6Bey={}"]
               + ["%6Bey={}&a=1", "access%5Ftoken={}", "a=1&ke%79={}", "%256Bey={}", "ACCESS%5fTOKEN={}"])


@pytest.mark.parametrize("line", _ENCODED_19)
def test_regression_encoded_names(uvicorn_logs, line):
    _access(line.format("opaque-value-1"))
    logging.getLogger("vg.test").warning("body %s", line.format("opaque-value-2"))
    text = uvicorn_logs()
    assert "Logging error" not in text and "opaque-value-1" not in text
    assert "opaque-value-2" not in log_redaction.mask(line.format("opaque-value-2"))


# dấu ngăn mã hoá + "=" viết thường (uvicorn giữ nguyên query client gửi)
@pytest.mark.parametrize("query", [
    "next=/cb%3Fkey={}", "next=%2Fcb%3Ftoken={}", "a=1%26password={}", "a=1%26secret={}", "%26key={}",
    "u=%2Fapi_key={}", "a=1%3Bsig={}", "a=1%253Fkey={}", "u=%252Fkey={}", "x%3Dtoken={}", "x%3Dkey={}",
    "!%6Bey={}", "a=*si%67={}", "~%6Bey={}", "key%3D={}", "u=/key={}", "a=1;sig={}",
    "next=%2Fcb%3Faccess_token%3D{}",
])
def test_regression_encoded_delimiter_in_query(uvicorn_logs, query):
    path = "/api/health?" + query.format("opaque-value-1")
    _access(path)
    text = uvicorn_logs()
    assert "Logging error" not in text and "opaque-value-1" not in text
    assert "REDACTED" in text and '"GET /api/health?' in text


def test_regression_harmless_query_kept():
    for line in ("/x?next=/cb%3Fpage=2", "/x?a=1%26sort=name", "/x?u=%2Fmonkey=banana", "/x/key/name",
                 "sort key=name"):
        assert log_redaction.mask(line) == line


@pytest.mark.parametrize("line", [
    "%61uthorization=Bearer {}", "a=1&%61uthorization=Bearer {}", "%6Bey=x,Bearer {}", "x?key%3Dx-api-key: {}",
    "%6Bey=a;secret: '{}'", 'password%3Daccess_token"="{}', "=password=}}}}Bearer {}", "u=%2Fapi_key=authorization: Bearer {}",
])
def test_regression_keyword_inside_masked_value(uvicorn_logs, line):
    line = line.format("opaquevalue123")
    out = log_redaction.mask(line)
    assert "opaquevalue123" not in out and log_redaction.mask(out) == out
    logging.getLogger("vg.test").warning("body %s", line)
    rec = logging.getLogger("vg.test").makeRecord("vg.test", logging.INFO, __file__, 1, "b %s", (line,), None)
    assert "opaquevalue123" not in rec.getMessage()
