"""Sync robustness: a sync never sticks at 'running'; records without identity are skipped; one bad record
does not poison the batch."""
import asyncio

import pytest

from api.asset_models import Asset
from api.connector_models import ConnectorConfig
from scanner.assets import service
from scanner.connectors import sync
from scanner.connectors.base import NormAlert, NormAsset
from tests._inventory import run_async, FakeConnector, fresh_db, load_fixture, make_config, run_sync_with


def _sync_bg_with(db, monkeypatch, fake=None, run_sync=None):
    import api.routes.connectors as routes
    cfg = make_config(db)
    cid = cfg.id
    if fake is not None:
        monkeypatch.setattr(sync, "connector_from_config", lambda _c: fake)
    if run_sync is not None:
        monkeypatch.setattr(sync, "run_sync", run_sync)
    monkeypatch.setattr(routes, "SessionLocal", db.session_factory)
    assert sync.claim_sync(db, cid)
    return routes, cid


def _status(db, cid):
    db.expire_all()
    c = db.get(ConnectorConfig, cid)
    return c.last_sync_status, c.last_sync_message


def test_exception_in_fetch_ends_in_error_status(monkeypatch):
    with fresh_db() as db:
        routes, cid = _sync_bg_with(db, monkeypatch, fake=FakeConnector(raises=RuntimeError("boom")))
        run_async(routes._sync_bg(cid))
        status, msg = _status(db, cid)
        assert status == "error" and "boom" in msg
        assert db.get(ConnectorConfig, cid).sync_started_at is None   # claim released


def test_failed_flush_then_exception_is_recorded(monkeypatch):
    """The session is in a failed state when run_sync raises: _sync_bg must roll back before re-querying."""
    with fresh_db() as db:
        async def bad_sync(session, cfg, **kw):
            session.add(Asset(dedup_key="host:dup"))
            session.add(Asset(dedup_key="host:dup"))
            session.flush()          # IntegrityError, session now needs rollback
        routes, cid = _sync_bg_with(db, monkeypatch, run_sync=bad_sync)
        run_async(routes._sync_bg(cid))
        assert _status(db, cid)[0] == "error"


def test_cancelled_sync_ends_in_error_status(monkeypatch):
    with fresh_db() as db:
        async def cancelled(session, cfg, **kw):
            raise asyncio.CancelledError()
        routes, cid = _sync_bg_with(db, monkeypatch, run_sync=cancelled)
        with pytest.raises(asyncio.CancelledError):
            run_async(routes._sync_bg(cid))
        status, msg = _status(db, cid)
        assert status == "error" and "interrupted" in msg


def test_boot_resets_stuck_running_rows(monkeypatch):
    import api.database
    import api.main
    with fresh_db() as db:
        cfg = make_config(db)
        cfg.last_sync_status = "running"
        ok = make_config(db, name="fine")
        ok.last_sync_status = "ok"
        db.commit()
        monkeypatch.setattr(api.database, "SessionLocal", db.session_factory)
        api.main._cleanup_stale_connector_syncs()
        assert _status(db, cfg.id)[0] == "error"
        assert _status(db, ok.id)[0] == "ok"


def test_records_without_identity_are_skipped_and_counted(monkeypatch):
    with fresh_db() as db:
        fake = FakeConnector(
            assets=[NormAsset(hostname="  ", ip=""), NormAsset(hostname="h1")],
            alerts=[NormAlert(external_id="1", title="no host"), NormAlert(external_id="2", hostname="h1")])
        cfg = run_sync_with(db, "TRELLIX_XDR", fake, monkeypatch)
        assert cfg.last_sync_status == "ok"
        assert cfg.last_sync_stats["skipped_no_key"] == 2
        assert "skipped 2" in cfg.last_sync_message
        assert [a.dedup_key for a in db.query(Asset).all()] == ["host:h1"]


def test_legacy_tenable_workbench_records_are_skipped(monkeypatch):
    from scanner.connectors.tenable import parse_vuln
    legacy = load_fixture("tenable_workbench_vulns_legacy.json")["vulnerabilities"]
    with fresh_db() as db:
        fake = FakeConnector(alerts=[parse_vuln(v) for v in legacy])
        cfg = run_sync_with(db, "TENABLE_IO", fake, monkeypatch)
        assert cfg.last_sync_status == "ok"
        assert db.query(Asset).count() == 0
        assert cfg.last_sync_stats["skipped_no_key"] == len(legacy)


def _poison_on(monkeypatch, bad_prefix):
    """upsert_asset that, for hostnames starting with bad_prefix, flushes a UNIQUE violation (real IntegrityError)."""
    real = service.upsert_asset

    def wrapper(db, norm, source):
        if (norm.get("hostname") or "").startswith(bad_prefix):
            db.add(Asset(dedup_key="host:dup"))
            db.add(Asset(dedup_key="host:dup"))
            db.flush()
        return real(db, norm, source)
    monkeypatch.setattr(sync, "upsert_asset", wrapper)


def test_one_bad_record_does_not_poison_the_batch(monkeypatch):
    """A record that violates a UNIQUE constraint is counted; the others in the same batch still commit."""
    _poison_on(monkeypatch, "bad")
    with fresh_db() as db:
        fake = FakeConnector(assets=[NormAsset(hostname="a"), NormAsset(hostname="bad"), NormAsset(hostname="b")])
        cfg = run_sync_with(db, "FORTINAC", fake, monkeypatch)
        assert sorted(a.dedup_key for a in db.query(Asset).all()) == ["host:a", "host:b"]
        assert cfg.last_sync_status == "ok"
        assert cfg.last_sync_stats["errors_total"] == 1 and cfg.last_sync_stats["assets"] == 2
        assert "1 errors" in cfg.last_sync_message


def test_error_list_is_capped(monkeypatch):
    _poison_on(monkeypatch, "bad")
    with fresh_db() as db:
        fake = FakeConnector(assets=[NormAsset(hostname=f"bad{i}") for i in range(60)])
        stats = run_async(_run(db, fake, monkeypatch))
        assert stats["errors_total"] == 60 and len(stats["errors"]) == 20


async def _run(db, fake, monkeypatch):
    cfg = make_config(db, "FORTINAC")
    monkeypatch.setattr(sync, "connector_from_config", lambda _c: fake)
    return await sync.run_sync(db, cfg)


def test_all_records_failing_gives_error_status(monkeypatch):
    monkeypatch.setattr(service, "upsert_asset", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    monkeypatch.setattr(sync, "upsert_asset", service.upsert_asset)
    with fresh_db() as db:
        cfg = run_sync_with(db, "FORTINAC", FakeConnector(assets=[NormAsset(hostname="a")]), monkeypatch)
        assert cfg.last_sync_status == "error"


def test_database_error_message_has_no_sql_text(monkeypatch):
    real = service.upsert_asset

    def wrapper(db, norm, source):
        db.add(Asset(dedup_key="host:dup"))
        db.add(Asset(dedup_key="host:dup"))
        db.flush()
        return real(db, norm, source)
    monkeypatch.setattr(sync, "upsert_asset", wrapper)
    with fresh_db() as db:
        cfg = run_sync_with(db, "FORTINAC", FakeConnector(assets=[NormAsset(hostname="a")]), monkeypatch)
        assert "UNIQUE constraint failed" in cfg.last_sync_message
        assert "INSERT" not in cfg.last_sync_message and "[SQL" not in cfg.last_sync_message
        assert "\n" not in cfg.last_sync_message


def test_plain_runtime_error_in_run_sync_is_recorded(monkeypatch):
    with fresh_db() as db:
        async def boom(session, cfg, **kw):
            raise RuntimeError("plain failure")
        routes, cid = _sync_bg_with(db, monkeypatch, run_sync=boom)
        run_async(routes._sync_bg(cid))
        assert _status(db, cid) == ("error", "plain failure")


def test_boot_reset_sets_timestamp(monkeypatch):
    import api.database
    import api.main
    with fresh_db() as db:
        cfg = make_config(db)
        cfg.last_sync_status = "running"
        db.commit()
        monkeypatch.setattr(api.database, "SessionLocal", db.session_factory)
        api.main._cleanup_stale_connector_syncs()
        db.expire_all()
        assert db.get(ConnectorConfig, cfg.id).last_sync_at is not None
