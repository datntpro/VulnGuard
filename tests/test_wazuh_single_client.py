"""One HTTP client per Wazuh sync, closed on success and on errors."""
import httpx
import pytest

from scanner.connectors import wazuh
from tests._inventory import run_async


class _Resp:
    def __init__(self, status=200, body=None, text="tok"):
        self.status_code, self._body, self.text = status, body or {"data": {"affected_items": []}}, text

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._body


def _install(monkeypatch, fail_on=None):
    made = []

    class Fake:
        def __init__(self, *a, **k):
            self.closed = False
            made.append(self)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            await self.aclose()

        async def aclose(self):
            self.closed = True

        async def post(self, url, **k):
            return _Resp()

        async def get(self, url, **k):
            if fail_on and fail_on in url:
                raise httpx.ConnectError("boom")
            if "/agents" in url:
                return _Resp(body={"data": {"affected_items": [{"id": "001", "name": "h1"}, {"id": "002", "name": "h2"}]}})
            return _Resp()

    monkeypatch.setattr(wazuh.httpx, "AsyncClient", Fake)
    return made


def _w(**cfg):
    return wazuh.WazuhConnector("https://w.invalid", cfg, {"username": "u", "password": "p"})


def test_one_client_serves_the_whole_asset_sync_and_is_closed(monkeypatch):
    made = _install(monkeypatch)
    w = _w()
    assert len(run_async(w.fetch_assets())) == 2
    assert len(made) == 1 and made[0].closed and w._client is None


def test_client_is_closed_when_a_call_fails(monkeypatch):
    made = _install(monkeypatch, fail_on="/agents")
    w = _w()
    with pytest.raises(httpx.ConnectError):
        run_async(w.fetch_vulns())
    assert len(made) == 1 and made[0].closed and w._client is None


def test_vuln_sync_and_connection_test_reuse_one_client(monkeypatch):
    made = _install(monkeypatch)
    w = _w()
    run_async(w.fetch_vulns())
    assert len(made) == 1 and made[0].closed
    made.clear()
    assert run_async(_w().test_connection())["ok"] is True
    assert len(made) == 1 and made[0].closed
