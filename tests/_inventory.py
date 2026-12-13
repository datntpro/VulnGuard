"""Shared harness for the asset-inventory tests: isolated DB, fake connector, fixture loader.

Not a test module (leading underscore). Later inventory test files import from here.
"""
import asyncio
import json
import os
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from api.connector_models import ConnectorConfig, ConnectorKind
from scanner.connectors.base import BaseConnector, NormAlert, NormAsset

FIXTURES = Path(__file__).parent / "fixtures" / "inventory"


def run_async(coro):
    """Run a coroutine on a private loop. ``asyncio.run`` would reset the thread's current event loop and break
    other tests that call ``asyncio.get_event_loop()``."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def load_fixture(name: str):
    """JSON fixtures are returned parsed, everything else as text."""
    p = FIXTURES / name
    text = p.read_text(encoding="utf-8")
    return json.loads(text) if name.endswith(".json") else text


@contextmanager
def fresh_db():
    """Temporary SQLite database with every model's tables, isolated from the session-wide test DB.

    Use as ``with fresh_db() as db:``; the session is closed and the file removed on exit.
    """
    import api.asset_models  # noqa: F401  (register tables)
    import api.connector_models  # noqa: F401
    from api.database import Base
    with tempfile.TemporaryDirectory(prefix="vginv_") as tmp:
        eng = create_engine(f"sqlite:///{os.path.join(tmp, 'inv.db')}",
                            connect_args={"check_same_thread": False})
        Base.metadata.create_all(bind=eng)
        Session = sessionmaker(autocommit=False, autoflush=False, bind=eng)
        db = Session()
        try:
            db.session_factory = Session  # for code that opens its own session (e.g. _sync_bg)
            yield db
        finally:
            db.close()
            eng.dispose()


class FakeConnector(BaseConnector):
    """In-memory connector. ``vulns`` is only used once the base class has ``fetch_vulns``."""
    kind = "FAKE"

    def __init__(self, assets: Optional[List[NormAsset]] = None, alerts: Optional[List[NormAlert]] = None,
                 vulns: Optional[list] = None, raises: Optional[BaseException] = None,
                 emits_alerts: bool = True):
        super().__init__(None, {}, {})
        self.assets, self.alerts, self.vulns, self.raises = assets or [], alerts or [], vulns or [], raises
        self.emits_alerts = emits_alerts

    async def fetch_assets(self):
        if self.raises:
            raise self.raises
        return list(self.assets)

    async def fetch_alerts(self):
        return list(self.alerts)

    async def fetch_vulns(self):
        return list(self.vulns)


def make_config(db, kind: str = "TRELLIX_XDR", name: str = "test connector") -> ConnectorConfig:
    cfg = ConnectorConfig(name=name, kind=ConnectorKind(kind), enabled=True, config={}, secrets_enc={})
    db.add(cfg)
    db.commit()
    return cfg


def run_sync_with(db, kind: str, connector: BaseConnector, monkeypatch) -> ConnectorConfig:
    """Create a ConnectorConfig row of ``kind`` and run the real ``run_sync`` with ``connector`` injected."""
    from scanner.connectors import sync
    cfg = make_config(db, kind)
    monkeypatch.setattr(sync, "connector_from_config", lambda _cfg: connector)
    run_async(sync.run_sync(db, cfg))
    db.refresh(cfg)
    return cfg


# ---------------------------------------------------------------------------------------------------------------
# P1 helpers
# ---------------------------------------------------------------------------------------------------------------
def client_as(role="ADMIN"):
    """``(TestClient, email)`` signed in as a fresh user of ``role`` (ADMIN / ANALYST / VIEWER, str or UserRole).

    The bearer token is set as a default header, so every call on the client is authenticated as that user.
    Uses the session-wide test DB, like the other RBAC tests.
    """
    from api.auth_models import UserRole
    from tests._authutil import bearer, login, make_user, new_client
    r = role if isinstance(role, UserRole) else UserRole[str(role).upper()]
    email, _ = make_user(r)
    c = new_client()
    c.headers.update(bearer(login(c, email)))
    return c, email


def make_kb(tmp_path, advisories=None, ranges=None, epss=None, kev=None) -> str:
    """Build a small knowledge-base sqlite under ``tmp_path`` and return its path.

    ``advisories`` rows use the ``advisory`` columns (``id`` and ``package``/``ecosystem`` required, the rest optional),
    ``epss`` = [{cve, epss, percentile, score_date}], ``kev`` = [{cve, date_added, ...}].
    ``ranges`` = rows of the KB v2 ``affected_range`` table (adv_id, cve, ecosystem, package, range_type, introduced, fixed,
    last_affected, versions_json).
    """
    from pathlib import Path
    from scanner.knowledge import store
    Path(tmp_path).mkdir(parents=True, exist_ok=True)
    path = str(Path(tmp_path) / "kb.sqlite")
    store.init_db(path)
    if advisories:
        store.bulk_insert(path, list(advisories))
    if epss:
        store.set_epss(path, list(epss))
    if kev:
        store.set_kev(path, list(kev))
    eco_counts: dict = {}
    for r in ranges or []:
        b = str(r.get("ecosystem") or "").split(":")[0]
        eco_counts[b] = eco_counts.get(b, 0) + 1
    for r in advisories or []:
        b = {"pypi": "PyPI", "npm": "npm", "debian": "Debian"}.get(str(r.get("ecosystem") or ""), str(r.get("ecosystem") or ""))
        eco_counts[b] = eco_counts.get(b, 0) + 1
    if ranges:
        store.bulk_insert_ranges(path, [{"source_package": None, **r} for r in ranges])
        store.set_meta(path, version="2026.12.01", schema_version=2)
    if eco_counts:
        store.set_meta(path, ecosystems=eco_counts)
    return path


def freeze_now(monkeypatch, dt: datetime):
    """Freeze ``datetime.now``/``utcnow`` as seen by the inventory modules that import ``datetime`` by name.

    Patches the ``datetime`` class in ``scanner.assets.service`` / ``scanner.connectors.sync`` (and the scheduler if
    already imported). Returns ``dt`` (naive UTC, as the code stores it).
    """
    import datetime as _dt
    import importlib
    import sys
    naive = dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt

    class _Frozen(_dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return naive.replace(tzinfo=timezone.utc).astimezone(tz) if tz else naive

        @classmethod
        def utcnow(cls):
            return naive

    for name in ("scanner.assets.service", "scanner.connectors.sync", "api.services.scheduler"):
        mod = sys.modules.get(name) or (importlib.import_module(name) if name != "api.services.scheduler" else None)
        if mod is not None and hasattr(mod, "datetime"):
            monkeypatch.setattr(mod, "datetime", _Frozen)
    return naive
