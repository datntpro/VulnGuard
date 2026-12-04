"""Anti-rollback state: the highest version accepted so far, per plugin id.

Known gap (until a signed release index exists): if the state file is deleted, the highest
signed version present on disk is accepted. A file that exists but cannot be read or parsed
fails closed.
"""
import json
import os
import stat
import tempfile
from typing import Dict

from api.plugins.manifest import ID_RE, parse_version

STATE_FILENAME = "plugin_state.json"
_MAX_STATE_BYTES = 64 << 10


class StateCorrupt(Exception):
    """The state file exists but is not usable."""


def read_state(path: str) -> Dict[str, str]:
    """{plugin id: highest accepted version}. A missing file gives {}."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return {}
    except OSError:
        raise StateCorrupt("state file cannot be accessed") from None
    try:
        # A symlink, directory or FIFO is not a state file we wrote.
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_STATE_BYTES:
            raise ValueError
        with open(path, "rb") as f:
            data = json.loads(f.read(_MAX_STATE_BYTES + 1))
        if type(data["schema"]) is not int or data["schema"] != 1 or not isinstance(data["highest"], dict):
            raise ValueError
        for plugin_id, version in data["highest"].items():
            if not ID_RE.fullmatch(plugin_id):
                raise ValueError
            parse_version(version)
        return dict(data["highest"])
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise StateCorrupt("state file is corrupt") from None


def record_version(path: str, plugin_id: str, version: str) -> None:
    """Raise the stored floor for plugin_id (never lowers it). Atomic: tmp + fsync + rename."""
    highest = read_state(path)
    old = highest.get(plugin_id)
    if old is not None and parse_version(old) >= parse_version(version):
        return
    highest[plugin_id] = version
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, suffix=".pluginstate.tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({"schema": 1, "highest": highest}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    try:
        dfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass
