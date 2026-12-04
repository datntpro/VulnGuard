"""vulnguard-plugin.json: strict parsing and schema checks.

Callers MUST verify the detached signature over the raw bytes before calling parse_manifest().
"""
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

MANIFEST_NAME = "vulnguard-plugin.json"
SIG_NAME = MANIFEST_NAME + ".sig"
MAX_MANIFEST_BYTES = 64 << 10
MAX_SIG_BYTES = 1 << 10
MAX_FILES = 2000
MAX_PATH_CHARS = 200
MAX_PATH_DEPTH = 8

SCHEMA = 1
PLUGIN_API = 1
CORE_VERSION = "1.0.0"          # same value as the FastAPI app version in api/main.py
PUBLISHER = "vulnguard"
PROVIDES_KINDS = ("scanners", "routes", "nav", "ai_providers", "report_kinds")

ID_RE = re.compile(r"[a-z][a-z0-9_]{1,31}")
_NUM = r"(0|[1-9][0-9]{0,5})"
_VERSION_RE = re.compile(rf"{_NUM}\.{_NUM}\.{_NUM}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_SEGMENT_RE = re.compile(r"[A-Za-z0-9._-]+")
_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_ENTRY_RE = re.compile(rf"({_IDENT}(?:\.{_IDENT})*):({_IDENT})")
_CLAUSE_RE = re.compile(r"\s*(==|!=|<=|>=|~=|<|>)\s*([0-9]{1,6}(?:\.[0-9]{1,6}){0,2})\s*")

_REQUIRED = frozenset({"schema", "id", "version", "plugin_api", "requires_core", "publisher",
                       "entry", "files", "permissions", "provides"})
_OPTIONAL = frozenset({"min_version"})


class ManifestError(ValueError):
    """The manifest is malformed or breaks a rule. The message never contains file contents."""


@dataclass(frozen=True)
class Manifest:
    id: str
    version: str
    plugin_api: int
    requires_core: str
    entry_module: str
    entry_function: str
    files: Dict[str, str]
    permissions: Tuple[str, ...]
    provides: Dict[str, Tuple[str, ...]]
    min_version: Optional[str] = None


def parse_version(value: Any) -> Tuple[int, int, int]:
    """MAJOR.MINOR.PATCH only (no pre-release or build suffix, so ordering is unambiguous)."""
    match = _VERSION_RE.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise ManifestError("version must be MAJOR.MINOR.PATCH")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def core_satisfies(spec: str, core_version: str = CORE_VERSION) -> bool:
    """Subset of PEP 440: comma-separated ==, !=, <=, >=, <, >, ~= on release numbers.

    Anything else (wildcards, pre-releases, ===) raises ManifestError.
    """
    core = parse_version(core_version)
    ok = True
    for clause in spec.split(","):
        match = _CLAUSE_RE.fullmatch(clause)
        if not match:
            raise ManifestError("unsupported requires_core specifier")
        op, parts = match.group(1), [int(p) for p in match.group(2).split(".")]
        want = tuple(parts + [0] * (3 - len(parts)))
        if op == "~=":
            if len(parts) < 2:
                raise ManifestError("~= needs at least MAJOR.MINOR")
            result = core >= want and core[:len(parts) - 1] == want[:len(parts) - 1]
        else:
            result = {"==": core == want, "!=": core != want, "<=": core <= want,
                      ">=": core >= want, "<": core < want, ">": core > want}[op]
        ok = ok and result
    return ok


def _check_path(path: str) -> Tuple[str, ...]:
    """A relative POSIX path made of plain ASCII segments; returns the segments."""
    if not path or len(path) > MAX_PATH_CHARS or unicodedata.normalize("NFC", path) != path:
        raise ManifestError("bad file path")
    parts = tuple(path.split("/"))          # a leading "/" or "//" gives an empty segment
    if len(parts) > MAX_PATH_DEPTH:
        raise ManifestError("file path too deep")
    for part in parts:
        # ASCII allow-list: excludes "\", ":" (drive letters), NUL and lookalike characters.
        if not _SEGMENT_RE.fullmatch(part) or part.endswith("."):   # also rejects "." and ".."
            raise ManifestError("bad file path")
        if part.casefold() == "__pycache__":
            raise ManifestError("compiled files are not allowed")
    if path.casefold().endswith((".pyc", ".pyo")):
        raise ManifestError("compiled files are not allowed")
    return parts


def _check_files(files: Any) -> Dict[str, str]:
    if not isinstance(files, dict) or not 0 < len(files) <= MAX_FILES:
        raise ManifestError("files must be a non-empty object")
    seen: Dict[str, Tuple[str, bool]] = {}       # casefolded prefix -> (exact prefix, is a file)
    for path, digest in files.items():
        parts = _check_path(path)
        if path.casefold() in (MANIFEST_NAME, SIG_NAME):
            raise ManifestError("files must not list the manifest or its signature")
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            raise ManifestError("file hash must be 64 lowercase hex characters")
        for depth in range(1, len(parts) + 1):
            prefix = "/".join(parts[:depth])
            entry = (prefix, depth == len(parts))
            if seen.setdefault(prefix.casefold(), entry) != entry:
                raise ManifestError("file paths collide")
    return dict(files)


def _strings(value: Any, name: str) -> Tuple[str, ...]:
    if (not isinstance(value, list) or not all(isinstance(v, str) and v for v in value)
            or len(set(value)) != len(value)):
        raise ManifestError(f"{name} must be a list of unique strings")
    return tuple(value)


def _no_duplicates(pairs):
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ManifestError("duplicate JSON key")
        out[key] = value
    return out


def _no_constants(_name):
    raise ManifestError("non-finite number")


def parse_manifest(raw: bytes) -> Manifest:
    """Parse and validate already-authenticated manifest bytes."""
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates,
                          parse_constant=_no_constants)
    except ManifestError:
        raise
    except (ValueError, RecursionError):
        raise ManifestError("manifest is not valid UTF-8 JSON") from None
    if not isinstance(data, dict):
        raise ManifestError("manifest must be an object")
    if _REQUIRED - data.keys() or data.keys() - _REQUIRED - _OPTIONAL:
        raise ManifestError("manifest has missing or unknown fields")
    if type(data["schema"]) is not int or data["schema"] != SCHEMA:
        raise ManifestError("unsupported manifest schema")
    if not isinstance(data["id"], str) or not ID_RE.fullmatch(data["id"]):
        raise ManifestError("bad plugin id")
    parse_version(data["version"])
    if "min_version" in data:
        parse_version(data["min_version"])
    if type(data["plugin_api"]) is not int:
        raise ManifestError("plugin_api must be an integer")
    if not isinstance(data["requires_core"], str):
        raise ManifestError("requires_core must be a string")
    if data["publisher"] != PUBLISHER:
        raise ManifestError("unknown publisher")
    files = _check_files(data["files"])
    entry = _ENTRY_RE.fullmatch(data["entry"]) if isinstance(data["entry"], str) else None
    if not entry:
        raise ManifestError("entry must be module:function")
    module_path = entry.group(1).replace(".", "/")
    if f"{module_path}.py" not in files and f"{module_path}/__init__.py" not in files:
        raise ManifestError("entry module is not listed in files")
    provides = data["provides"]
    if not isinstance(provides, dict) or provides.keys() - set(PROVIDES_KINDS):
        raise ManifestError("provides has unknown keys")
    return Manifest(
        id=data["id"], version=data["version"], plugin_api=data["plugin_api"],
        requires_core=data["requires_core"], entry_module=entry.group(1),
        entry_function=entry.group(2), files=files,
        permissions=_strings(data["permissions"], "permissions"),
        provides={kind: _strings(provides.get(kind, []), kind) for kind in PROVIDES_KINDS},
        min_version=data.get("min_version"),
    )
