"""Read-only, cached access to the knowledge base for bulk consumers (matcher, intel adapter).

One read-only sqlite connection per thread and path; it is reopened when the file is replaced (the updater swaps
the file atomically, so inode/mtime/size change). The per-call helpers in `store.py` stay for one-off lookups.
"""
import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

MAX_ROWS = 5000
_local = threading.local()


def _sig(path: str):
    st = os.stat(path)
    return (st.st_ino, st.st_mtime_ns, st.st_size)


class KBReader:
    def __init__(self, path: str):
        self.path = path
        self.sig = _sig(path)
        self.conn = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
        self.conn.row_factory = sqlite3.Row
        self._v2: Optional[bool] = None
        self._meta: Optional[Dict[str, Any]] = None

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass

    def _q(self, sql: str, args=()) -> List[sqlite3.Row]:
        try:
            return self.conn.execute(sql, args).fetchall()
        except sqlite3.OperationalError:          # table missing (older KB)
            return []

    @property
    def meta(self) -> Dict[str, Any]:
        if self._meta is None:
            self._meta = {}
            for r in self._q("SELECT key, value FROM meta"):
                try:
                    self._meta[r["key"]] = json.loads(r["value"])
                except (TypeError, ValueError):
                    pass
        return self._meta

    @property
    def version(self) -> Optional[str]:
        return self.meta.get("version")

    @property
    def has_ranges(self) -> bool:
        """True for a v2 KB that carries affected ranges (schema_version >= 2 and the table is not empty)."""
        if self._v2 is None:
            self._v2 = bool(self._q("SELECT 1 FROM affected_range LIMIT 1"))
        return self._v2

    def ranges(self, ecosystem: str, package: str) -> List[Dict[str, Any]]:
        from scanner.inventory.names import canonical_ecosystem
        return [dict(r) for r in self._q("SELECT * FROM affected_range WHERE ecosystem=? AND package=? LIMIT ?",
                                         (canonical_ecosystem(ecosystem), package, MAX_ROWS))]

    def advisories(self, base_ecosystem: str, package: str) -> List[Dict[str, Any]]:
        """v1 `advisory` rows of a package (ecosystem without release, lower case, as the builder stores it)."""
        return [dict(r) for r in self._q("SELECT * FROM advisory WHERE ecosystem=? AND package=? LIMIT ?",
                                         (base_ecosystem.lower(), package.lower(), MAX_ROWS))]

    def cve_info(self, cve: str) -> Dict[str, Any]:
        """Best severity label / CVSS of an id from the advisory table ({} when unknown)."""
        rows = self._q("SELECT severity, cvss, summary FROM advisory WHERE cve=? OR ghsa=? LIMIT 20", (cve, cve))
        best: Dict[str, Any] = {}
        for r in rows:
            if r["cvss"] is not None and (best.get("cvss") is None or r["cvss"] > best["cvss"]):
                best["cvss"] = r["cvss"]
            if r["severity"] and not best.get("severity"):
                best["severity"] = r["severity"]
            if r["summary"] and not best.get("summary"):
                best["summary"] = r["summary"]
        return best


def get_reader(path: Optional[str] = None) -> Optional[KBReader]:
    """The thread's reader for the KB file, or None when there is no (readable) KB."""
    if path is None:
        from scanner.knowledge.store import kb_path
        path = kb_path()
    try:
        sig = _sig(path)
    except OSError:
        return None
    cache: Dict[str, KBReader] = _local.__dict__.setdefault("readers", {})
    r = cache.get(path)
    if r is not None and r.sig != sig:
        r.close()
        r = None
    if r is None:
        try:
            r = KBReader(path)
        except sqlite3.Error:
            return None
        cache[path] = r
    return r


def reset_thread_cache() -> None:
    for r in list(_local.__dict__.get("readers", {}).values()):
        r.close()
    _local.__dict__["readers"] = {}
