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

MAX_ROWS = 20000                  # per (ecosystem, package) lookup; a result of exactly this size counts as truncated
_local = threading.local()


def _sig(path: str):
    st = os.stat(path)
    return (st.st_ino, st.st_mtime_ns, st.st_size)


class KBReader:
    MAX_ROWS = MAX_ROWS

    def __init__(self, path: str):
        self.path = path
        self.sig = _sig(path)
        self.conn = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
        self.conn.row_factory = sqlite3.Row
        self._v2: Optional[bool] = None
        self._intel: Optional[bool] = None
        self._kev: Optional[bool] = None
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

    def ecosystem_loaded(self, base: str) -> bool:
        """True when the KB was built with rows for this ecosystem (`meta.ecosystems`, keyed by bucket name). A KB
        without that metadata cannot tell, and is treated as covering everything."""
        eco = self.meta.get("ecosystems")
        if not isinstance(eco, dict):
            return True
        n = eco.get(base)
        return isinstance(n, int) and n > 0

    @property
    def has_intel(self) -> bool:
        """True when the KB carries EPSS or KEV rows (then it is the source of truth for scoring)."""
        if getattr(self, "_intel", None) is None:
            self._intel = bool(self._q("SELECT 1 FROM epss LIMIT 1") or self._q("SELECT 1 FROM kev LIMIT 1"))
        return self._intel

    @property
    def has_kev(self) -> bool:
        """True when the KB build actually contains KEV rows (a build whose KEV download failed has none)."""
        if getattr(self, "_kev", None) is None:
            self._kev = bool(self._q("SELECT 1 FROM kev LIMIT 1"))
        return self._kev

    def epss(self, cve: str) -> Optional[float]:
        rows = self._q("SELECT epss FROM epss WHERE cve=?", (cve,))
        return rows[0]["epss"] if rows else None

    def is_kev(self, cve: str) -> bool:
        return bool(self._q("SELECT 1 FROM kev WHERE cve=? LIMIT 1", (cve,)))

    def count(self, table: str) -> int:
        if table not in ("epss", "kev"):
            return 0
        rows = self._q(f"SELECT COUNT(*) AS n FROM {table}")      # nosec B608 (constant table names)
        return int(rows[0]["n"]) if rows else 0

    def ranges(self, ecosystem: str, package: str) -> List[Dict[str, Any]]:
        from scanner.inventory.names import canonical_ecosystem
        return [dict(r) for r in self._q("SELECT * FROM affected_range WHERE ecosystem=? AND package=? ORDER BY rowid LIMIT ?",
                                         (canonical_ecosystem(ecosystem), package, self.MAX_ROWS))]

    def advisories(self, base_ecosystem: str, package: str) -> List[Dict[str, Any]]:
        """v1 `advisory` rows of a package (ecosystem without release, lower case, as the builder stores it)."""
        return [dict(r) for r in self._q("SELECT * FROM advisory WHERE ecosystem=? AND package=? ORDER BY rowid LIMIT ?",
                                         (base_ecosystem.lower(), package.lower(), self.MAX_ROWS))]

    def cve_info(self, cve: str) -> Dict[str, Any]:
        """Best severity label / CVSS of an id from the advisory table ({} when unknown)."""
        col = "ghsa" if cve.startswith("GHSA-") else "cve"                    # one indexed column, never both
        rows = self._q(f"SELECT severity, cvss, summary FROM advisory WHERE {col}=? LIMIT 20", (cve,))  # nosec B608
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
