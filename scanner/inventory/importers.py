"""CSV import of assets and software: strict limits, per-row validation, values stored as text and never evaluated.

``parse_csv`` only parses and validates (no database). ``plan``/``apply`` live in ``api/routes/asset_import.py``.
"""
import csv
import io
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from api.asset_models import AssetType, Criticality, Exposure
from scanner.assets.service import (
    MAX_HOSTNAME_LEN, OWNER_MAX, TAG_MAX, TAGS_MAX, has_bad_chars, has_identity, invalid_hostname, norm_ip, norm_mac,
)

MAX_ROWS = 10_000
MAX_COLUMNS = 40
MAX_CELL = 1000
MAX_ERRORS_LISTED = 100

ASSET_COLUMNS = ("hostname", "ip", "mac", "asset_type", "os", "os_version", "criticality", "exposure", "owner", "tags")
SOFTWARE_COLUMNS = ("hostname", "ip", "mac", "name", "version", "vendor", "purl", "cpe")
KINDS = {"assets": ASSET_COLUMNS, "software": SOFTWARE_COLUMNS}



class ImportFileError(ValueError):
    """The whole file is rejected (HTTP 422); ``status`` lets the route answer 413 for size problems."""

    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.status = status


@dataclass
class RowError:
    line: int
    field: str
    reason: str


@dataclass
class ParsedCsv:
    kind: str
    rows: List[Tuple[int, Dict]] = field(default_factory=list)       # (line number, validated values)
    errors: List[RowError] = field(default_factory=list)
    errors_total: int = 0
    warnings: List[str] = field(default_factory=list)
    delimiter: str = ","
    row_count: int = 0                                                # data rows seen (valid + invalid)


def _decode(raw: bytes) -> str:
    from api.config import settings
    if len(raw) > settings.asset_import_max_bytes:
        raise ImportFileError("File quá lớn", 413)
    if b"\x00" in raw:
        raise ImportFileError("File chứa byte NUL")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ImportFileError("File phải là UTF-8")


def _delimiter(text: str) -> str:
    head = text.split("\n", 1)[0]
    return ";" if head.count(";") > head.count(",") else ","


def _err(res: ParsedCsv, line: int, fld: str, reason: str) -> None:
    res.errors_total += 1
    if len(res.errors) < MAX_ERRORS_LISTED:
        res.errors.append(RowError(line, fld, reason))


def _text(v: str, name: str, max_len: int) -> Optional[str]:
    v = (v or "").strip()
    if not v:
        return None
    if len(v) > max_len:
        raise ValueError(f"{name}: dài quá {max_len} ký tự")
    if has_bad_chars(v):
        raise ValueError(f"{name}: chứa ký tự điều khiển")
    return v


def _enum(v: str, cls, name: str):
    v = (v or "").strip()
    if not v:
        return None
    try:
        return cls(v.upper()).value
    except ValueError:
        raise ValueError(f"{name}: giá trị không hợp lệ")


def _identity(row: Dict) -> Dict:
    host = _text(row.get("hostname"), "hostname", MAX_HOSTNAME_LEN)
    ip_raw = _text(row.get("ip"), "ip", 64)
    mac_raw = _text(row.get("mac"), "mac", 64)
    if ip_raw and not norm_ip(ip_raw):
        raise ValueError("ip: không phải địa chỉ IP hợp lệ")
    if mac_raw and not norm_mac(mac_raw):
        raise ValueError("mac: không hợp lệ")
    out = {"hostname": host, "ip": ip_raw, "mac": mac_raw}
    if not has_identity(out) or (host and invalid_hostname(host) and not (ip_raw or mac_raw)):
        raise ValueError("hostname/ip/mac: cần ít nhất một định danh hợp lệ")
    return out


def _asset_row(row: Dict) -> Dict:
    out = _identity(row)
    out["os"] = _text(row.get("os"), "os", 200)
    out["os_version"] = _text(row.get("os_version"), "os_version", 100)
    out["asset_type"] = _enum(row.get("asset_type"), AssetType, "asset_type")
    out["criticality"] = _enum(row.get("criticality"), Criticality, "criticality")
    out["exposure"] = _enum(row.get("exposure"), Exposure, "exposure")
    out["owner"] = _text(row.get("owner"), "owner", OWNER_MAX)
    tags = []
    for t in (row.get("tags") or "").split(";"):
        t = _text(t, "tags", TAG_MAX)
        if t and t.lower() not in {x.lower() for x in tags}:
            tags.append(t)
    if len(tags) > TAGS_MAX:
        raise ValueError(f"tags: tối đa {TAGS_MAX} tag")
    out["tags"] = tags
    return {k: v for k, v in out.items() if v not in (None, [])}


def _software_row(row: Dict) -> Dict:
    out = _identity(row)
    name = _text(row.get("name"), "name", 300)
    if not name:
        raise ValueError("name: bắt buộc")
    out["name"] = name
    out["version"] = _text(row.get("version"), "version", 100)
    out["vendor"] = _text(row.get("vendor"), "vendor", 200)
    purl = _text(row.get("purl"), "purl", 500)
    if purl:
        from scanner.inventory import purl as purl_mod
        p = purl_mod.parse(purl)
        if p is None:
            raise ValueError("purl: không đúng dạng pkg:<type>/<name>")
        purl = p.to_string()
        if len(purl) > 500:
            raise ValueError("purl: quá dài sau khi chuẩn hoá")
    cpe = _text(row.get("cpe"), "cpe", 300)
    if cpe:
        from scanner.inventory import cpe as cpe_mod
        cpe = cpe_mod.parse(cpe)
        if cpe is None:
            raise ValueError("cpe: không đúng dạng CPE 2.2/2.3 (vendor/product không được là wildcard)")
    out["purl"], out["cpe"] = purl, cpe
    return {k: v for k, v in out.items() if v is not None}


_ROW_FN = {"assets": _asset_row, "software": _software_row}


def parse_csv(raw: bytes, kind: str) -> ParsedCsv:
    """Validate a CSV upload. File-level problems raise ``ImportFileError``; bad rows become ``errors``."""
    if kind not in KINDS:
        raise ImportFileError("kind không hợp lệ")
    text = _decode(raw)
    res = ParsedCsv(kind=kind, delimiter=_delimiter(text))
    try:
        reader = csv.reader(io.StringIO(text, newline=""), delimiter=res.delimiter, strict=True)
        header = next(reader, None)
        if not header:
            raise ImportFileError("File rỗng")
        if len(header) > MAX_COLUMNS:
            raise ImportFileError(f"Tối đa {MAX_COLUMNS} cột")
        cols = [h.strip().lower() for h in header]
        known = KINDS[kind]
        dup = sorted({c for c in cols if c and c in known and cols.count(c) > 1})
        if dup:
            raise ImportFileError("Cột bị lặp: " + ", ".join(dup))
        for c in dict.fromkeys(cols):
            if c and c not in known:
                res.warnings.append(f"Cột không dùng: {c[:50]}")
        if not any(c in cols for c in ("hostname", "ip", "mac")):
            raise ImportFileError("Cần ít nhất một cột hostname, ip hoặc mac")
        if kind == "software" and "name" not in cols:
            raise ImportFileError("Cần cột name")
        fn = _ROW_FN[kind]
        for values in reader:
            line = reader.line_num
            if not values or all(not v.strip() for v in values):
                continue
            res.row_count += 1
            if res.row_count > MAX_ROWS:
                raise ImportFileError(f"Tối đa {MAX_ROWS} dòng dữ liệu", 422)
            if len(values) > MAX_COLUMNS:
                _err(res, line, "-", f"quá {MAX_COLUMNS} cột")
                continue
            row = {c: (values[i] if i < len(values) else "") for i, c in enumerate(cols) if c in known}
            too_long = next((c for c, v in row.items() if len(v) > MAX_CELL), None)
            if too_long:
                _err(res, line, too_long, f"dài quá {MAX_CELL} ký tự")
                continue
            try:
                res.rows.append((line, fn(row)))
            except ValueError as e:
                msg = str(e)
                fld, _, reason = msg.partition(": ")
                _err(res, line, fld if reason else "-", reason or msg)
    except csv.Error as e:
        raise ImportFileError(f"CSV không hợp lệ: {str(e)[:100]}")
    return res
