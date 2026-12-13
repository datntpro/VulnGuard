"""PURL / CPE normalisation and software identity on replace_software."""
import pytest

from api.asset_models import AssetSoftware
from scanner.assets.service import MAX_SOFTWARE_PER_ASSET, replace_software, upsert_asset
from scanner.inventory import cpe, purl
from tests._inventory import fresh_db, load_fixture

V = load_fixture("purl_vectors.json")


@pytest.mark.parametrize("v", V["valid"], ids=[x["purl"][:50] for x in V["valid"]])
def test_valid_purl_vectors(v):
    p = purl.parse(v["purl"])
    assert p is not None and p.to_string() == v["canonical"]
    assert purl.to_osv(p) == (v["ecosystem"], v["name"])


@pytest.mark.parametrize("bad", V["invalid"] + ["pkg:pypi/" + "a" * 600, None, 5, ["pkg:pypi/a"]])
def test_invalid_purls_are_none(bad):
    assert purl.parse(bad) is None


def test_deb_source_package_and_default_distro():
    p = purl.parse("pkg:deb/debian/libssl3@3.0.11-1?arch=amd64&upstream=openssl")
    assert purl.source_package(p) == "openssl"
    assert purl.to_osv(p, default_distro="debian-12") == ("Debian:12", "libssl3")
    assert purl.source_package(purl.parse("pkg:deb/debian/openssl@3?upstream=openssl")) is None


@pytest.mark.parametrize("args,expected", [
    (("debian", "12", "deb", "curl", "7.88.1-10", "amd64", None),
     "pkg:deb/debian/curl@7.88.1-10?arch=amd64&distro=debian-12"),
    (("ubuntu", "22.04", "deb", "libssl3", "3.0.2", None, "openssl"),
     "pkg:deb/ubuntu/libssl3@3.0.2?distro=ubuntu-22.04&upstream=openssl"),
    (("rocky", "9", "rpm", "bash", "1:5.1.8-6.el9", "x86_64", None),
     "pkg:rpm/rocky/bash@5.1.8-6.el9?arch=x86_64&distro=rocky-9&epoch=1"),
    (("alpine", "3.19", "apk", "busybox", "1.36.1-r5", None, None),
     "pkg:apk/alpine/busybox@1.36.1-r5?distro=alpine-3.19"),
    (("debian", "12", "msi", "x", "1", None, None), None),
    (("debian", "12", "deb", "bad\nname", "1", None, None), None),
    (("debian", "12", "deb", "", "1", None, None), None),
])
def test_from_os_package(args, expected):
    assert purl.from_os_package(*args) == expected


def test_from_os_package_roundtrips_to_osv():
    s = purl.from_os_package("debian", "12", "deb", "curl", "7.88.1-10", "amd64", None)
    assert purl.to_osv(purl.parse(s)) == ("Debian:12", "curl")


@pytest.mark.parametrize("raw,expected", [
    ("cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*", "cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*"),
    ("CPE:2.3:A:Apache:HTTP_Server:2.4.1:*:*:*:*:*:*:*", "cpe:2.3:a:apache:http_server:2.4.1:*:*:*:*:*:*:*"),
    ("cpe:/a:openssl:openssl:1.1.1k", "cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*"),
    ("cpe:/o:cisco:ios:12.2%2855%29se", "cpe:2.3:o:cisco:ios:12.2\\(55\\)se:*:*:*:*:*:*:*"),
    ("cpe:2.3:a:*:openssl:1:*:*:*:*:*:*:*", None),
    ("cpe:2.3:a:openssl:*:1:*:*:*:*:*:*:*", None),
    ("cpe:2.3:a:open*:openssl:1:*:*:*:*:*:*:*", None),
    ("cpe:2.3:a:openssl:openssl:1", None),
    ("cpe:2.3:x:a:b:1:*:*:*:*:*:*:*", None),
    ("cpe:/a:-:b", None),
    ("cpe:2.3:a:a\\:b:c:1:*:*:*:*:*:*:*", "cpe:2.3:a:a\\:b:c:1:*:*:*:*:*:*:*"),
    ("cpe:2.3:a:" + "x" * 300 + ":p:1:*:*:*:*:*:*:*", None),
    ("cpe:2.3:a:x:p\n:1:*:*:*:*:*:*:*", None),
    ("", None), (None, None), ("junk", None),
])
def test_cpe_parse(raw, expected):
    assert cpe.parse(raw) == expected


def test_replace_software_normalises_and_caps():
    with fresh_db() as db:
        a = upsert_asset(db, {"hostname": "h1"}, "wazuh")
        replace_software(db, a, [
            {"name": "curl", "version": "7.88.1-10", "purl": "pkg:deb/debian/curl@7.88.1-10?distro=debian-12&upstream=curl8",
             "cpe": "cpe:/a:haxx:curl:7.88.1"},
            {"name": "bad\x00na\u202eme", "version": "1" * 300, "purl": "not a purl", "cpe": "cpe:2.3:a:*:*:*:*:*:*:*:*:*:*"},
            {"name": "   "},
            {"name": "x", "version": None},
        ], "wazuh")
        rows = {r.name: r for r in db.query(AssetSoftware).all()}
        assert set(rows) == {"curl", "badname", "x"}
        c = rows["curl"]
        assert (c.ecosystem, c.pkg_name, c.source_name) == ("Debian:12", "curl", "curl8")
        assert c.cpe == "cpe:2.3:a:haxx:curl:7.88.1:*:*:*:*:*:*:*"
        b = rows["badname"]
        assert len(b.version) == 100 and b.purl is None and b.ecosystem is None and b.cpe is None
        replace_software(db, a, [{"name": "n%d" % i} for i in range(MAX_SOFTWARE_PER_ASSET + 5)], "wazuh")
        assert db.query(AssetSoftware).count() == MAX_SOFTWARE_PER_ASSET


@pytest.mark.parametrize("distro,eco", [
    ("rocky-linux-9", "Rocky Linux:9"), ("rockylinux-9.3", "Rocky Linux:9"), ("rocky-9.3", "Rocky Linux:9"),
    ("almalinux-os-9", "AlmaLinux:9"), ("alma-9", "AlmaLinux:9"), ("almalinux-8.9", "AlmaLinux:8"),
    ("ubuntu-22.04.3", "Ubuntu:22.04"), ("ubuntu-22.04", "Ubuntu:22.04"), ("ubuntu-jammy", None),
    ("debian-12.4", "Debian:12"), ("debian-" + "9" * 40, None), ("debian-\u0661\u0662", None),
    ("alpine-3.19.1", "Alpine:v3.19"), ("alpine-v3.19", "Alpine:v3.19"), ("alpine-edge", None),
])
def test_distro_aliases_and_ascii_release(distro, eco):
    p = purl.parse(f"pkg:deb/x/curl@1?distro={distro}")
    assert purl.to_osv(p)[0] == eco


def test_identity_never_exceeds_column_sizes():
    """SQLite stores any length; Postgres raises DataError. Assert against the declared column sizes."""
    from sqlalchemy import inspect as sa_inspect
    limits = {c.name: c.type.length for c in AssetSoftware.__table__.columns if getattr(c.type, "length", None)}
    long_ns, long_name = "a" * 200, "b" * 250
    items = [
        {"name": "n1", "version": "1", "purl": f"pkg:npm/%40{long_ns}/{long_name}@1.0.0"},          # pkg_name > 300
        {"name": "n2", "version": "1", "purl": "pkg:deb/debian/x@1?distro=debian-" + "9" * 400},    # release digits
        {"name": "n3", "version": "1", "purl": "pkg:generic/" + "c" * 480 + "@1"},                  # near the purl cap
        {"name": "n4", "version": "1", "purl": "pkg:pypi/" + "d" * 480 + "?" + "q=" + "%41" * 10},
        {"name": "n5", "version": "1", "purl": "pkg:npm/%40" + "e" * 100 + "/" + "f" * 150 + "@1"},
    ]
    with fresh_db() as db:
        a = upsert_asset(db, {"hostname": "h-long"}, "wazuh")
        replace_software(db, a, items, "wazuh")
        rows = db.query(AssetSoftware).all()
        assert len(rows) == 5
        for r in rows:
            for col, n in limits.items():
                v = getattr(r, col, None)
                assert v is None or len(v) <= n, (r.name, col, len(v), n)
        big = {r.name: r for r in rows}
        assert big["n1"].pkg_name is None and big["n1"].purl is None             # identity dropped, row kept
        assert big["n2"].ecosystem is None
