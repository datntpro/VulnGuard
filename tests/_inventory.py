"""Shared harness for the asset-inventory tests: isolated DB, fake connector, fixture loader.

Not a test module (leading underscore). Later inventory test files import from here.
"""
import asyncio
import json
import os
import tempfile
from contextlib import contextmanager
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
