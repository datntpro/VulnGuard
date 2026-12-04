#!/usr/bin/env python3
"""#179: remove a legacy OOB collector write key from stored pentest data.

Builds before #177 put the raw write key in callback URLs, so rows written by them may still hold it.
Run from the repository root (see docs/PENTEST_AGENT.md, "Rotating the collector write key"):

    python -m scripts.scrub_legacy_oob_key                 # dry-run: counts per table.column
    python -m scripts.scrub_legacy_oob_key --apply         # rewrite rows, rescan, VACUUM, truncate the WAL
    python -m scripts.scrub_legacy_oob_key --scan-files storage/    # list files that still hold the key

The OLD key comes from VG_LEGACY_OOB_WRITE_KEY, stdin, or a hidden prompt — never from the command line.
`--pattern` covers a lost key: it replaces whatever sits between the PENTEST_OOB_URL base and a callback token.
Nothing printed by this script contains a stored value or the key.

Exit codes: 0 done / nothing left; 1 residue (or files found); 2 refused (nothing changed).
"""
import argparse
import getpass
import json
import os
import re
import sqlite3
import sys
from pathlib import Path
from urllib.parse import quote, quote_plus, urlsplit

KEY_ENV = "VG_LEGACY_OOB_WRITE_KEY"
PLACEHOLDER = "<legacy_write_key>"
MIN_KEY_LEN = 12
TABLE_PREFIX = "pentest_"
UNFINISHED = ("PENDING", "RUNNING", "WAITING_APPROVAL", "PAUSED")    # these runs can still write rows
_CHUNK = 1 << 20
_OVERLAP = 4096


class Refused(Exception):
    pass


def key_forms(key: str) -> list:
    """Raw, JSON-escaped and single/double percent-encoded spellings, longest first."""
    forms = {key, json.dumps(key)[1:-1], json.dumps(key, ensure_ascii=False)[1:-1]}
    for enc in (lambda s: quote(s, safe=""), quote, quote_plus):
        once = enc(key)
        forms.update((once, enc(once)))
    return sorted(forms, key=len, reverse=True)


def segment_pattern(base_url: str) -> "re.Pattern":
    """`<base>/<segment>/<token>` with any separator raw or single/double percent-encoded. Group 1 is kept."""
    sp = urlsplit(base_url)
    if sp.scheme not in ("http", "https") or not sp.netloc:
        raise Refused("--pattern needs PENTEST_OOB_URL set to the collector base the old callbacks used")
    slash, colon = r"(?:/|%(?:25)?2F)", r"(?::|%(?:25)?3A)"
    netloc = colon.join(re.escape(part) for part in sp.netloc.split(":"))
    stop = r"%(?:25)?(?:2F|3F|26|23)"       # encoded / ? & #
    segment = r"(?:(?!" + stop + r")[^/?#&=\s\"'<>\\])+"
    return re.compile(r"(" + sp.scheme + colon + slash + slash + netloc + slash + r")(?!vgw1-|__hits)" + segment
                      + r"(?=" + slash + r"[0-9a-f]{16,64}(?![0-9a-z]))", re.IGNORECASE)


class Scrubber:
    def __init__(self, key: str = "", pattern: "re.Pattern" = None):
        self._literal = re.compile("|".join(map(re.escape, key_forms(key))), re.IGNORECASE) if key else None
        self._segment = pattern

    def text(self, value: str) -> str:
        if self._segment is not None:
            value = self._segment.sub(lambda m: m.group(1) + PLACEHOLDER, value)
        if self._literal is not None:
            value = self._literal.sub(PLACEHOLDER, value)
        return value

    def obj(self, value):
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {self.text(k): self.obj(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.obj(v) for v in value]
        return value

    def column(self, value: str, is_json: bool) -> str:
        """New stored value; the SAME string when nothing matched (untouched rows stay byte-identical)."""
        if is_json:
            try:
                loaded = json.loads(value)
            except (ValueError, RecursionError):
                return self.text(value)
            cleaned = self.obj(loaded)
            return value if cleaned == loaded else json.dumps(cleaned)
        return self.text(value)

    def count(self, text: str) -> int:
        n = 0
        for rx in (self._segment, self._literal):
            if rx is not None:
                n += sum(1 for _ in rx.finditer(text))
        return n


# ───────── database ─────────
def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def database_path() -> Path:
    from api.config import settings
    url = settings.database_url
    if not url.startswith("sqlite:///"):
        raise Refused("only SQLite databases are supported (check DATABASE_URL)")
    path = Path(url[len("sqlite:///"):].split("?", 1)[0])
    if not path.is_file():      # sqlite would silently create an empty file and report "nothing found"
        raise Refused(f"database file not found: {path} (set DATABASE_URL)")
    return path


def connect(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(path), timeout=30, isolation_level=None)   # explicit transactions
    con.text_factory = lambda b: b.decode("utf-8", "replace")
    return con


def tables(con) -> list:
    rows = con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
    return [r[0] for r in rows if r[0].startswith(TABLE_PREFIX)]


def unfinished_runs(con) -> int:
    if "pentest_runs" not in tables(con):
        return 0
    marks = ", ".join("?" * len(UNFINISHED))
    return con.execute(f"SELECT COUNT(*) FROM pentest_runs WHERE upper(status) IN ({marks})", UNFINISHED).fetchone()[0]


def walk(con, scrubber: Scrubber, apply: bool) -> dict:
    """{(table, column): rows that match}. With apply=True the rows are rewritten (caller owns the transaction)."""
    found = {}
    for table in tables(con):
        for _, column, decl, *_rest in con.execute(f"PRAGMA table_info({_q(table)})").fetchall():
            is_json = "JSON" in (decl or "").upper()
            changes = []
            cursor = con.execute(f"SELECT rowid, {_q(column)} FROM {_q(table)} WHERE typeof({_q(column)}) = 'text'")
            for rowid, value in cursor:
                new = scrubber.column(value, is_json)
                if new != value:
                    changes.append((rowid, new))
            if not changes:
                continue
            found[(table, column)] = len(changes)
            if apply:
                sql = f"UPDATE {_q(table)} SET {_q(column)} = ? WHERE rowid = ?"
                for rowid, new in changes:
                    try:
                        con.execute(sql, (new, rowid))
                    except sqlite3.IntegrityError:      # unique column (graph node key): keep both rows
                        con.execute(sql, (f"{new}#{rowid}", rowid))
    return found


def backup(con, path: Path) -> Path:
    target = path.with_name(path.name + ".pre-scrub")
    try:
        os.close(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:
        raise Refused(f"backup already exists: {target} (delete it first)")
    dst = sqlite3.connect(str(target))
    try:
        con.backup(dst)
    finally:
        dst.close()
    return target


def compact(con) -> bool:
    """Drop old bytes kept in free pages and the WAL. False if another connection prevented it."""
    ok = True
    try:
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.execute("VACUUM")
        row = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()    # VACUUM writes through the WAL
        ok = not (row and row[0])
    except sqlite3.OperationalError as e:
        print(f"compaction failed: {e}")
        ok = False
    return ok


# ───────── files ─────────
def count_in_file(path: Path, scrubber: Scrubber) -> int:
    total, tail = 0, ""
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_CHUNK)
            if not chunk:
                return total
            text = tail + chunk.decode("latin-1")
            total += scrubber.count(text) - scrubber.count(tail)
            tail = text[-_OVERLAP:]


def scan_files(root: Path, scrubber: Scrubber) -> int:
    if not root.is_dir():
        raise Refused("--scan-files needs an existing directory")
    listed = unreadable = 0
    for dirpath, _dirs, names in os.walk(root, followlinks=False):
        for name in sorted(names):
            p = Path(dirpath) / name
            if p.is_symlink() or not p.is_file():
                continue
            try:
                n = count_in_file(p, scrubber)
            except OSError:
                unreadable += 1
                print(f"unreadable: {scrubber.text(str(p))}")
                continue
            if n:
                listed += 1
                print(f"{scrubber.text(str(p))}: {n}")
    print(f"{listed} file(s) hold the key; {unreadable} unreadable. Compressed content (PDF, zip, gz) is not searched.")
    return 1 if listed or unreadable else 0


# ───────── CLI ─────────
class _Parser(argparse.ArgumentParser):
    def error(self, message):      # argparse would echo the offending argument, which may be a key
        raise Refused(f"invalid arguments. The key is never accepted on the command line (use {KEY_ENV}, "
                      "stdin or the prompt); see --help")


def parse_args(argv):
    p = _Parser(prog="python -m scripts.scrub_legacy_oob_key", allow_abbrev=False,
                description="Remove a legacy OOB write key from pentest_* tables (dry-run by default).")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="rewrite matching rows (default: dry-run)")
    mode.add_argument("--scan-files", metavar="DIR", help="only list files under DIR that hold the key")
    p.add_argument("--pattern", action="store_true", help="old key lost: match <PENTEST_OOB_URL>/<segment>/<token>")
    p.add_argument("--backup", action="store_true", help="with --apply: write <db>.pre-scrub (mode 0600) first")
    p.add_argument("--force", action="store_true", help="run even though a pentest run is not finished")
    args, extra = p.parse_known_args(argv)
    if extra:
        p.error("")
    if args.backup and not args.apply:
        raise Refused("--backup only applies together with --apply")
    return args


def read_key(required: bool) -> str:
    key = os.environ.get(KEY_ENV, "")
    if not key and required:
        key = getpass.getpass("Old OOB write key: ") if sys.stdin.isatty() else sys.stdin.readline()
    key = key.strip()
    if (key or required) and len(key) < MIN_KEY_LEN:
        raise Refused(f"the key must be at least {MIN_KEY_LEN} characters (shorter strings would hit unrelated data)")
    return key


def run(argv) -> int:
    args = parse_args(argv)
    key = read_key(required=not args.pattern)
    pattern = None
    if args.pattern:
        from scanner.pentest.settings import pentest_settings
        pattern = segment_pattern((pentest_settings.oob_url or "").strip())
    scrubber = Scrubber(key, pattern)
    if args.scan_files:
        return scan_files(Path(args.scan_files), scrubber)

    path = database_path()
    print(f"database: {path}")
    con = connect(path)
    try:
        if unfinished_runs(con) and not args.force:
            raise Refused(f"a pentest run is not finished ({'/'.join(UNFINISHED)}); stop it first (or pass --force)")
        if args.backup:
            target = backup(con, path)
            print(f"WARNING: {target} still holds the key. Delete it as soon as you have checked the result.")
        con.execute("PRAGMA secure_delete = ON")
        con.execute("BEGIN IMMEDIATE" if args.apply else "BEGIN")
        try:
            found = walk(con, scrubber, apply=args.apply)
            con.execute("COMMIT")
        except BaseException:
            con.execute("ROLLBACK")
            raise
        for (table, column), n in sorted(found.items()):
            print(f"{table}.{column}: {n} rows")
        if not found:
            print("no matching rows")
        if not args.apply:
            print("dry-run: nothing changed" + ("; re-run with --apply" if found else ""))
            return 0

        residue = walk(con, scrubber, apply=False)
        compacted = compact(con)
    finally:
        con.close()
    for (table, column), n in sorted(residue.items()):
        print(f"RESIDUE {table}.{column}: {n} rows")
    left = 0
    if key:      # raw bytes of the database and WAL, including tables outside pentest_*
        literal = Scrubber(key)
        left = sum(count_in_file(f, literal) for f in (path, Path(f"{path}-wal")) if f.is_file())
        if left:
            print(f"RESIDUE: the database files still hold the key ({left} occurrence(s))")
    if not compacted:
        print("the database could not be compacted; stop the API and worker, then run --apply again")
    if residue or left or not compacted:
        return 1
    print("done: rescan found 0 matches")
    return 0


def main(argv=None) -> int:
    try:
        return run(sys.argv[1:] if argv is None else argv)
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    except sqlite3.Error as e:
        print(f"database error: {type(e).__name__}: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
