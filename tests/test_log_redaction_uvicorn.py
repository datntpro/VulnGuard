"""#189: bộ lọc che log không được làm hỏng AccessFormatter của uvicorn (nó tự tách record.args)."""
import copy
import io
import logging
import logging.config

import pytest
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
