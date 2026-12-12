"""Safe asset dedup: no IP-only merge across different hostnames, FQDN/short normalisation, MAC formats."""
import time

import pytest
from sqlalchemy import create_engine, text

from api.asset_models import Asset
from scanner.assets.service import (
    backfill_hostname_short, norm_host, norm_ip, norm_mac, short_name, upsert_asset,
)
from tests._inventory import fresh_db


def up(db, **kw):
    a = upsert_asset(db, kw, "test")
    db.commit()
    return a


def names(db):
    return sorted((a.hostname or a.dedup_key) for a in db.query(Asset).all())


def test_dhcp_same_ip_two_hosts_stay_two_assets():
    with fresh_db() as db:
        a = up(db, hostname="laptop-a", ip="10.0.0.5")
        b = up(db, hostname="laptop-b", ip="10.0.0.5")
        assert a.id != b.id and names(db) == ["laptop-a", "laptop-b"]
        assert up(db, hostname="laptop-a", ip="10.0.0.9").id == a.id and a.ip == "10.0.0.9"


def test_ip_only_observation_unique_match_merges():
    with fresh_db() as db:
        a = up(db, hostname="web", ip="10.0.0.5")
        assert up(db, ip="10.0.0.5").id == a.id and db.query(Asset).count() == 1


def test_ip_only_with_two_named_assets_creates_or_reuses_ip_asset():
    with fresh_db() as db:
        up(db, hostname="a", ip="10.0.0.5")
        up(db, hostname="b", ip="10.0.0.5")
        x = up(db, ip="10.0.0.5")
        assert x.dedup_key == "ip:10.0.0.5" and db.query(Asset).count() == 3
        assert up(db, ip="10.0.0.5").id == x.id and db.query(Asset).count() == 3


def test_hostname_observation_may_adopt_an_ip_only_asset():
    with fresh_db() as db:
        x = up(db, ip="10.0.0.7")
        y = up(db, hostname="named", ip="10.0.0.7")
        assert x.id == y.id and y.hostname == "named"


@pytest.mark.parametrize("first,second", [("web-01", "web-01.corp.local"), ("web-01.corp.local", "web-01"),
                                          ("WEB-01.", "web-01.Corp.Local")])
def test_short_and_fqdn_merge_both_directions(first, second):
    with fresh_db() as db:
        a = up(db, hostname=first)
        b = up(db, hostname=second)
        assert a.id == b.id and db.query(Asset).count() == 1
        assert "." in b.hostname or "." not in first       # never replaces an FQDN by its short form


def test_fqdn_is_kept_when_short_name_arrives_later():
    with fresh_db() as db:
        up(db, hostname="web-01.corp.local")
        a = up(db, hostname="web-01")
        assert a.hostname == "web-01.corp.local" and a.hostname_short == "web-01"


def test_short_upgrades_to_fqdn():
    with fresh_db() as db:
        up(db, hostname="web-01")
        a = up(db, hostname="web-01.corp.local")
        assert a.hostname == "web-01.corp.local" and db.query(Asset).count() == 1


def test_different_fqdns_same_label_are_separate_and_short_is_ambiguous():
    with fresh_db() as db:
        a = up(db, hostname="web-01.a.local", ip="10.1.0.1")
        b = up(db, hostname="web-01.b.local", ip="10.1.0.2")
        assert a.id != b.id
        c = up(db, hostname="web-01")                           # ambiguous, no IP → new asset
        assert c.id not in (a.id, b.id) and db.query(Asset).count() == 3
        d = up(db, hostname="web-02")
        assert d.id not in (a.id, b.id, c.id)


def test_ambiguous_short_name_is_broken_by_ip():
    with fresh_db() as db:
        a = up(db, hostname="web-01.a.local", ip="10.1.0.1")
        up(db, hostname="web-01.b.local", ip="10.1.0.2")
        assert up(db, hostname="web-01", ip="10.1.0.1").id == a.id


def test_hostname_that_is_an_ip_is_treated_as_ip():
    with fresh_db() as db:
        a = up(db, hostname="10.0.0.9")
        assert a.hostname is None and a.ip == "10.0.0.9" and a.dedup_key == "ip:10.0.0.9"


@pytest.mark.parametrize("fmt", ["AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff", "AABBCCDDEEFF", "aa:bb:cc:dd:ee:ff"])
def test_mac_formats_are_one_asset(fmt):
    with fresh_db() as db:
        a = up(db, mac="aa:bb:cc:dd:ee:ff", hostname="m1")
        b = up(db, mac=fmt)
        assert a.id == b.id and db.query(Asset).count() == 1 and a.mac == "aa:bb:cc:dd:ee:ff"


def test_invalid_mac_is_ignored_and_empty_hostname_is_missing():
    assert norm_mac("not-a-mac") is None and norm_mac("aa:bb:cc") is None and norm_mac(None) is None
    with fresh_db() as db:
        a = up(db, mac="zz", hostname="  ", ip="10.0.0.3")
        assert a.dedup_key == "ip:10.0.0.3"
        with pytest.raises(ValueError):
            upsert_asset(db, {"mac": "zz", "hostname": "  ", "ip": "999.1.1.1"}, "t")


def test_mac_rename_keeps_asset_and_different_mac_same_ip_is_new():
    with fresh_db() as db:
        a = up(db, mac="aa:bb:cc:dd:ee:01", hostname="old", ip="10.0.0.5")
        assert up(db, mac="aa:bb:cc:dd:ee:01", hostname="new").id == a.id and a.hostname == "new"
        b = up(db, mac="aa:bb:cc:dd:ee:02", ip="10.0.0.5")
        assert b.id != a.id


def test_normalisers():
    assert norm_host("Web-01.Corp.") == "web-01.corp" and norm_host("10.0.0.1") is None
    assert norm_host("a" * 300) is None and norm_host("   ") is None
    assert norm_ip("010.0.0.1") is None and norm_ip(" 10.0.0.1 ") == "10.0.0.1"
    assert norm_ip("2001:DB8::1") == "2001:db8::1"
    assert short_name("a.b.c") == "a" and short_name(None) is None


def test_long_and_hostile_hostnames_do_not_crash_or_match():
    with fresh_db() as db:
        up(db, hostname="web-01")
        long = ".".join(["a"] * 10000)
        with pytest.raises(ValueError):
            upsert_asset(db, {"hostname": "h" * 300}, "t")
        with pytest.raises(ValueError):
            upsert_asset(db, {"hostname": long}, "t")
        a = up(db, hostname="web_%")                             # LIKE wildcards are never interpreted
        assert db.query(Asset).count() == 2 and a.hostname == "web_%"
        b = up(db, hostname="wеb-01")                            # Cyrillic е: a different host
        assert b.hostname != "web-01" and db.query(Asset).count() == 3


def test_upsert_stays_fast_with_many_assets():
    with fresh_db() as db:
        db.bulk_insert_mappings(Asset, [{"id": f"i{i}", "dedup_key": f"host:h{i}.corp.local",
                                         "hostname": f"h{i}.corp.local", "hostname_short": f"h{i}",
                                         "ip": f"10.{i // 60000}.{(i // 250) % 250}.{i % 250}"}
                                        for i in range(20000)])
        db.commit()
        t = time.perf_counter()
        up(db, hostname="h19999")
        up(db, hostname="brand-new", ip="9.9.9.9")
        assert (time.perf_counter() - t) < 1.0


def test_backfill_fills_hostname_short_once(tmp_path):
    from api.database import Base
    import api.asset_models  # noqa: F401
    from api.pentest_migrations import run
    eng = create_engine(f"sqlite:///{tmp_path}/b.db")
    Base.metadata.create_all(bind=eng)
    with eng.begin() as c:
        c.execute(text("INSERT INTO assets (id, dedup_key, hostname) VALUES ('1','host:a.x.local','A.X.local'),"
                       "('2','host:a','a'),('3','ip:1.1.1.1',NULL)"))
    run(eng)                                    # applies m0016 (column exists already: benign) + sets the mark
    assert backfill_hostname_short(eng) == 2
    with eng.connect() as c:
        assert dict(c.execute(text("SELECT id, hostname_short FROM assets")).fetchall()) == \
            {"1": "a", "2": "a", "3": None}
    run(eng)
    assert backfill_hostname_short(eng) == 0     # second boot: nothing pending
