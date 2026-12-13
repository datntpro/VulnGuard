"""Existing scan / web scan CSV exports neutralise spreadsheet formulas (same rule as the inventory export)."""
import csv
import io
from types import SimpleNamespace as NS

import api.domain_models  # noqa: F401  (register tables before fresh_db creates them)
import api.webscan_models  # noqa: F401
from api.routes.scans import _export_csv
from api.routes.webscans import export_webscan
from api.webscan_models import WebFinding, WebScan
from tests._inventory import fresh_db, run_async

EVIL = ['=HYPERLINK("http://x.example","c")', "+cmd|' /C calc'!A0", "-1+1", "@SUM(1+1)", "\t=x", "  =1+1"]


def _body(resp):
    async def collect():
        return b"".join([c if isinstance(c, bytes) else c.encode() async for c in resp.body_iterator])
    data = run_async(collect())
    return list(csv.reader(io.StringIO(data.decode("utf-8-sig"), newline="")))


def test_scan_csv_export_is_formula_safe():
    vulns = [NS(severity=NS(value="HIGH"), status=NS(value="OPEN"), scan_type=NS(value="SCA"), tool=e, title=e,
                cve=None, rule_id=e, cwe=e, cvss_score=7.5, file_path=e, line_start=3, package_name=e,
                package_version=e, fixed_version=e, description=e, ai_false_positive_likelihood=None,
                ai_fix_suggestion=e, waiver=None, fingerprint=e) for e in EVIL]
    rows = _body(_export_csv(NS(), vulns, "x"))
    assert len(rows) == 1 + len(EVIL)
    for row in rows[1:]:
        for v in row:
            assert not v or v[0] not in "=+-@\t\r", row
    assert rows[1][7] == "7.5" and rows[1][9] == "3"           # numbers stay numbers


def test_webscan_csv_export_is_formula_safe():
    with fresh_db() as db:
        db.add(WebScan(id="ws1", domain_id="d1"))
        for i, e in enumerate(EVIL):
            db.add(WebFinding(id=f"f{i}", scan_id="ws1", template_id=e, name=e, severity="high", host=e,
                              matched_at=e, remediation=e, cve=None, cwe=e))
        db.commit()
        resp = export_webscan("ws1", format="csv", request=None, async_=False, db=db)
        rows = _body(resp)
    assert len(rows) == 1 + len(EVIL)
    for row in rows[1:]:
        for v in row:
            assert not v or v[0] not in "=+-@\t\r", row


def test_scan_csv_keeps_multiline_text_cells():
    text = "Untrusted input reaches query.\nUse bound parameters."
    code = "def f(x):\n\tdb.execute(q, (x,))"
    v = NS(severity=NS(value="HIGH"), status=NS(value="OPEN"), scan_type=NS(value="SAST"), tool="t", title="t",
           cve=None, rule_id="r", cwe="", cvss_score=None, file_path="a.py", line_start=1, package_name="",
           package_version="", fixed_version="", description=text, ai_false_positive_likelihood=None,
           ai_fix_suggestion=code, waiver=None, fingerprint="f")
    row = _body(_export_csv(NS(), [v], "x"))[1]
    assert row[13] == text and row[15] == code


def test_webscan_csv_keeps_multiline_remediation():
    text = "Step 1: upgrade.\nStep 2: restart."
    with fresh_db() as db:
        db.add(WebScan(id="ws2", domain_id="d1"))
        db.add(WebFinding(id="f1", scan_id="ws2", template_id="t", name="n", severity="high", host="h",
                          matched_at="m", remediation=text))
        db.commit()
        rows = _body(export_webscan("ws2", format="csv", request=None, async_=False, db=db))
    assert rows[1][8] == text
