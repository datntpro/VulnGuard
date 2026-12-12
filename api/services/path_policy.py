"""Chính sách đường dẫn dùng chung: allow-list thư mục cho scan_path (M-3) và File Assistant (H-1).

- Allow-list: realpath (symlink/`..` không thoát ra ngoài), so khớp CHÍNH XÁC sau realpath
  (Linux/Docker phân biệt hoa/thường).
- Deny-list (storage của app, thư mục credential trong home, file .env/khoá): so sánh
  casefold + Unicode NFC trên CẢ dạng chưa resolve lẫn dạng đã resolve — APFS/NTFS mặc định
  không phân biệt hoa/thường nên `STORAGE` hay `.SSH` là cùng một nơi.
- Bí danh storage (bind mount, vd SCAN_WORKSPACE trỏ vào thư mục repo → `/workspace/storage` chính là
  `/app/storage`, hoặc trỏ thẳng vào `storage/db`):
  Linux/Docker so danh tính mount (/proc/self/mountinfo) — đúng ở mọi độ sâu;
  thêm (st_dev, st_ino) của storage và thư mục con của nó cho hệ không có /proc.
- Thư mục con của storage là symlink (vd `storage/reports` → ổ đĩa khác): đích của nó cũng là storage.
- Thư mục được chọn (kind="dir") được duyệt có giới hạn (số thư mục, thời gian), KHÔNG đi theo symlink:
  từ chối nếu bên dưới, ở mọi độ sâu, có bí danh storage hoặc symlink trỏ vào storage.
  Hết giới hạn mà chưa duyệt xong thì TỪ CHỐI (fail closed).
  Symlink trỏ vào thư mục CHA của storage (vd `/`, thư mục cài app) được chấp nhận: symlink kiểu này
  hay gặp trong cây hợp lệ (rootfs giải nén) và công cụ quét không đi theo symlink thư mục.
- `storage/scan_uploads` KHÔNG phải root client chọn được (upload do server tự sinh).
TOCTOU còn lại (thư mục bị thay bằng symlink sau khi validate) được chấp nhận.
"""
import logging
import os
import re
import tempfile
import time
import unicodedata
from pathlib import Path
from typing import Literal

from api.config import settings

logger = logging.getLogger(__name__)

# Thư mục credential trong $HOME (cùng tập với Coworker Host + vài mục bổ sung).
_HOME_SENSITIVE = [".ssh", ".gnupg", ".aws", ".azure", ".config", ".docker", ".kube",
                   ".local", ".netrc", ".npmrc", ".pypirc", ".gitconfig", ".git-credentials",
                   "Library", ".vulnguard_coworker"]
_SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".keychain", ".keychain-db", ".jks", ".kdbx")
_SENSITIVE_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "secret.key", ".netrc",
                    ".git-credentials"}
# Prefix of the per-scan SCM clone directories.
SCM_WORKDIR_PREFIX = "vgscm_"


_MOUNTINFO = "/proc/self/mountinfo"   # Linux only
# Storage subdirectories whose inodes are also treated as storage.
_STORAGE_TREE_DEPTH = 2
_STORAGE_TREE_MAX = 2_000
# How far below each root storage_aliases() looks, and how many directories it examines at most.
_ALIAS_MAX_DEPTH = 3
_ALIAS_MAX_DIRS = 20_000
_ALIAS_MAX_SECONDS = 5.0
# Bounds of the walk below a selected directory (_storage_reached_from) come from
# settings.path_check_max_dirs / settings.path_check_max_seconds (defaults 100,000 / 5 s).


class PathNotAllowed(ValueError):
    """Đường dẫn nằm ngoài allow-list hoặc không hợp lệ.

    `public` = True khi lý do được phép trả cho client (đường dẫn nằm trong root cho phép).
    """

    def __init__(self, reason: str, public: bool = False):
        super().__init__(reason)
        self.public = public


def _split_csv(value: str) -> list[str]:
    return [p.strip() for p in (value or "").split(",") if p.strip()]


def _norm(x: str) -> str:
    return unicodedata.normalize("NFC", x).casefold()


def _cf_parts(p) -> tuple:
    return tuple(_norm(x) for x in Path(p).parts)


def _under_ci(p, base) -> bool:
    """p nằm trong (hoặc bằng) base — casefold + NFC."""
    pp, bp = _cf_parts(p), _cf_parts(base)
    return len(pp) >= len(bp) and pp[:len(bp)] == bp


_FIRMLINK = "/System/Volumes/Data"


def _forms(p) -> list[str]:
    """Dạng tuyệt đối chưa resolve + dạng đã resolve (+ bỏ/thêm firmlink macOS)."""
    raw = os.path.abspath(str(p))
    res = os.path.realpath(str(p))
    out = [raw] if raw == res else [raw, res]
    for x in list(out):
        if x.startswith(_FIRMLINK + "/"):
            out.append(x[len(_FIRMLINK):])
        else:
            out.append(_FIRMLINK + x)
    return list(dict.fromkeys(out))


def _clean_roots(items: list[str]) -> list[str]:
    roots = []
    for r in items:
        if not os.path.isabs(r):
            logger.warning("Bỏ qua root không phải đường dẫn tuyệt đối: %r", r)
            continue
        real = os.path.realpath(r)
        if real == os.path.sep:
            logger.warning("Root '/' cho phép mọi đường dẫn (trừ vùng nhạy cảm) — không khuyến nghị")
        elif not os.path.isdir(real):
            logger.warning("Root không tồn tại: %r", r)
        roots.append(real)
    return roots


def allowed_scan_roots() -> list[str]:
    configured = _split_csv(settings.scan_allowed_roots)
    if configured:
        roots = _clean_roots(configured)
        if roots:
            return roots
        logger.warning("SCAN_ALLOWED_ROOTS không có mục hợp lệ — dùng mặc định")
    if settings.deploy_mode == "docker":
        return [os.path.realpath("/workspace")]
    return [os.path.realpath(str(Path.home()))]


def file_assistant_roots() -> list[str]:
    configured = _clean_roots(_split_csv(settings.file_assistant_allowed_roots))
    return configured or allowed_scan_roots()


def _under(real: str, root: str) -> bool:
    try:
        return os.path.commonpath([real, root]) == root
    except ValueError:  # khác ổ đĩa / trộn tuyệt đối-tương đối
        return False


def scm_workspace_base() -> str:
    """Parent directory of the SCM clone working directories. It is inside the app storage, so
    clones are never part of a tree a path scan may select."""
    return os.path.join(settings.storage_dir, "scm_work")


def legacy_scm_base() -> str:
    """Where earlier versions cloned: an interrupted run may have left `vgscm_*` there."""
    return os.environ.get("SCAN_WORKSPACE") or tempfile.gettempdir()


def _holds_leftover_clone(p, bases: list[str]) -> bool:
    """Scanning `p` would walk into a leftover clone directly below one of `bases`.
    Without leftovers the base stays selectable: it is often the user's own source folder."""
    for b in bases:
        if not _under_ci(b, p):
            continue
        try:
            with os.scandir(b) as entries:
                for e in entries:
                    if _norm(e.name).startswith(SCM_WORKDIR_PREFIX) and e.is_dir(follow_symlinks=False):
                        logger.warning("Path scan refused: remove leftover clone directory %r", e.path)
                        return True
        except OSError:
            continue
    return False


def _in_scm_workdir(p, bases: list[str]) -> bool:
    """p is inside (or is) a `vgscm_*` directory directly below one of `bases`."""
    pp = _cf_parts(p)
    for b in bases:
        bp = _cf_parts(b)
        if len(pp) > len(bp) and pp[:len(bp)] == bp and pp[len(bp)].startswith(SCM_WORKDIR_PREFIX):
            return True
    return False


def _env_file_path() -> list[str]:
    ef = settings.model_config.get("env_file")
    files = [ef] if isinstance(ef, str) else list(ef or [])
    return [p for f in files for p in _forms(f)]


def _inode(p) -> tuple | None:
    try:
        st = os.stat(p)
    except (OSError, ValueError):
        return None
    return (st.st_dev, st.st_ino) if st.st_ino else None   # 0: filesystem without inode numbers


def _storage_tree() -> tuple[frozenset, tuple[str, ...]]:
    """(inodes, linked directories) of the storage.

    Inodes: the storage directory and its subdirectories (db, scm_work, reports, …): any of them
    may be mounted somewhere on its own. Linked directories: where a symlinked subdirectory
    points, outside the storage; what is there is storage too."""
    storage = os.path.realpath(settings.storage_dir)
    found, linked, level, count = set(), [], [settings.storage_dir], 0
    for depth in range(_STORAGE_TREE_DEPTH + 1):
        below = []
        for d in level:
            count += 1
            if count > _STORAGE_TREE_MAX:
                break
            inode = _inode(d)
            if inode is not None:
                found.add(inode)
            if depth == _STORAGE_TREE_DEPTH:
                continue
            try:
                with os.scandir(d) as entries:
                    for e in entries:
                        if e.is_dir(follow_symlinks=False):
                            below.append(e.path)
                        elif e.is_symlink() and os.path.isdir(e.path):
                            dest = os.path.realpath(e.path)
                            # a link to a parent of the storage would make everything storage
                            if not _under_ci(dest, storage) and not _under_ci(storage, dest):
                                linked.append(dest)
            except OSError:
                continue
        level = below
    found.update(i for d in linked if (i := _inode(d)) is not None)
    return frozenset(found), tuple(dict.fromkeys(linked))


def _storage_forms(linked: tuple[str, ...]) -> list[str]:
    return [f for d in (settings.storage_dir, *linked) for f in _forms(d)]


def _unescape(field: str) -> str:
    """mountinfo writes space, tab, newline and backslash as \\ooo."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def _mount_table() -> list[tuple[str, str, str]]:
    """(mount point, device "major:minor", directory of that filesystem mounted there)."""
    try:
        with open(_MOUNTINFO, encoding="utf-8", errors="surrogateescape") as f:
            fields = [line.split() for line in f]
    except OSError:
        return []
    return [(_unescape(x[4]), x[2], _unescape(x[3])) for x in fields if len(x) > 4]


def _location(path: str, table: list) -> tuple[str, str] | None:
    """(device, path inside that filesystem) of `path`: the same for every bind mount of it."""
    best = None
    for point, dev, root in table:
        if _under(path, point) and (best is None or len(point) >= len(best[0])):
            best = (point, dev, root)   # longest mount point; the later entry is on top
    if best is None:
        return None
    return best[1], os.path.normpath(os.path.join(best[2], os.path.relpath(path, best[0])))


def _mounts_below(path: str, table: list) -> list[str]:
    return [point for point, _, _ in table if point != path and _under(point, path)]


def _mounted_storage(path: str, kind: str, table: list, linked: tuple[str, ...]) -> list[str]:
    """Where mounts make (part of) the storage visible at `path` or, for a directory, below it.

    Returns `path` itself when it is inside the storage, deeper paths when it contains it."""
    if not table:
        return []
    path = os.path.realpath(path)
    targets = [t for s in (os.path.realpath(settings.storage_dir), *linked)
               for p in (s, *_mounts_below(s, table)) if (t := _location(p, table))]
    hits = []
    for point in (path, *(_mounts_below(path, table) if kind == "dir" else ())):
        here = _location(point, table)
        if here is None:
            continue
        for dev, target in targets:
            if dev != here[0]:
                continue
            # casefold: the host filesystem behind a mount may be case-insensitive
            if _under_ci(here[1], target):
                hits.append(point)
            elif kind == "dir" and _under_ci(target, here[1]):
                below = os.path.join(point, *Path(target).parts[len(Path(here[1]).parts):])
                seen = _location(below, table)
                # another mount on top of that directory hides the storage
                if seen and seen[0] == dev and _under_ci(seen[1], target):
                    hits.append(below)
    return hits


def _find_aliases(roots: list[str], storage: list[str], targets: frozenset) -> tuple[str, ...]:
    """Breadth-first, no symlink following, bounded by depth, directory count and time."""
    homes = {_cf_parts(h) for h in _forms(Path.home())}
    storage_parts = {_cf_parts(s) for s in storage}
    found, level, seen = [], list(dict.fromkeys(roots)), 0
    if settings.deploy_mode != "docker":
        # A native install defaults to the home directory: walking it would delay start-up (and
        # raise macOS privacy prompts). _is_storage_inode() still refuses paths inside an alias.
        level = [r for r in level if not any(_under_ci(h, r) for h in _forms(Path.home()))]
    deadline = time.monotonic() + _ALIAS_MAX_SECONDS
    for depth in range(_ALIAS_MAX_DEPTH + 1):
        below = []
        for d in level:
            if _cf_parts(d) in storage_parts:
                continue
            seen += 1
            if seen > _ALIAS_MAX_DIRS or time.monotonic() > deadline:
                logger.warning("Storage alias search stopped early after %d directories; "
                               "set SCAN_ALLOWED_ROOTS to a narrower folder", seen - 1)
                return tuple(found)
            if _inode(d) in targets:
                found.append(d)
                continue
            if depth == _ALIAS_MAX_DEPTH:
                continue
            # home dotfile directories and Library are refused anyway: do not walk them
            in_home = _cf_parts(d) in homes
            try:
                with os.scandir(d) as entries:
                    for e in entries:
                        if in_home and (e.name.startswith(".") or _norm(e.name) == "library"):
                            continue
                        if e.is_dir(follow_symlinks=False):
                            below.append(e.path)
            except OSError:
                continue
        level = below
    return tuple(found)


_alias_cache: dict[tuple, tuple[str, ...]] = {}


def storage_aliases() -> tuple[str, ...]:
    """Paths at or below the scan roots that show the app storage (or part of it) under another name.

    From the mount table (any depth), plus a bounded walk comparing inodes. Computed once per
    configuration (primed at start-up) and cached."""
    key = (settings.storage_dir, settings.scan_allowed_roots, settings.file_assistant_allowed_roots,
           settings.deploy_mode, str(Path.home()), _MOUNTINFO)
    found = _alias_cache.get(key)
    if found is None:
        targets, linked = _storage_tree()
        if not targets:
            return ()   # storage not created yet: look again next time
        roots = list(dict.fromkeys(allowed_scan_roots() + file_assistant_roots()))
        storage, table = _storage_forms(linked), _mount_table()
        mounted = [h for r in roots for h in _mounted_storage(r, "dir", table, linked)
                   if not any(_under_ci(h, s) for s in storage)]
        found = tuple(dict.fromkeys([*mounted, *_find_aliases(roots, storage, targets)]))
        _alias_cache[key] = found
    return found


def _is_storage_inode(p, targets: frozenset) -> bool:
    """p or one of its ancestors is the storage directory (or a subdirectory of it) under any name."""
    path = Path(p)
    return bool(targets) and any(_inode(x) in targets for x in (path, *path.parents))


class _CheckIncomplete(Exception):
    """A bound stopped the walk before the whole directory was seen."""


def _storage_reached_from(top: str) -> str | None:
    """First entry at any depth below the directory `top` that leads to the storage: a directory
    that is the storage (or part of it) under another name, or a symlink pointing into it.

    Breadth-first, no symlink following. None only when the whole tree was seen; raises
    _CheckIncomplete when the directory count or time bound is reached first."""
    targets, linked = _storage_tree()
    storage = _storage_forms(linked)
    storage += [f for a in storage_aliases() for f in _forms(a)]
    level, seen = [top], 0
    # One read per call: a later settings change cannot widen a walk already running.
    max_dirs = settings.path_check_max_dirs
    max_seconds = settings.path_check_max_seconds
    deadline = time.monotonic() + max_seconds

    def in_time():   # per directory (empty ones too) and per entry (one directory may be huge)
        if time.monotonic() > deadline:
            raise _CheckIncomplete(f"over {max_seconds} seconds")

    while level:
        below = []
        for d in level:
            seen += 1
            if seen > max_dirs:
                raise _CheckIncomplete(f"more than {max_dirs} directories")
            in_time()
            try:
                with os.scandir(d) as entries:
                    for e in entries:
                        in_time()
                        if e.is_symlink():
                            dest = os.path.realpath(e.path)
                            if any(_under_ci(dest, s) for s in storage) \
                                    or _is_storage_inode(dest, targets):
                                return e.path
                        elif e.is_dir(follow_symlinks=False):
                            if _inode(e.path) in targets:
                                return e.path
                            below.append(e.path)
            except OSError:
                continue
        level = below
    return None


def _deny_reason(candidates: list[str], kind: str) -> str | None:
    storage_inodes, linked = _storage_tree()
    storage = _storage_forms(linked)
    storage += [f for a in storage_aliases() for f in _forms(a)]
    mounts = _mount_table()
    scm_bases = _forms(legacy_scm_base())
    homes = _forms(Path.home())
    sens_dirs = [f for h in homes for d in _HOME_SENSITIVE for f in _forms(os.path.join(h, d))]
    for p in candidates:
        # Chặn MỌI mục dotfile/dotdir cấp cao nhất trong $HOME (.claude.json, .codex/, .cargo/,
        # .m2/, .terraform.d/, …) — danh sách liệt kê luôn thiếu — và Library.
        pp = _cf_parts(p)
        for h in homes:
            hp = _cf_parts(h)
            if len(pp) > len(hp) and pp[:len(hp)] == hp and \
                    (pp[len(hp)].startswith(".") or pp[len(hp)] == "library"):
                return "nằm trong dotfile/thư mục cấu hình của home (chứa credential)"
            if kind == "dir" and len(hp) >= len(pp) and hp[:len(pp)] == pp:
                return "là home (hoặc thư mục cha của home) — hãy chọn thư mục dự án cụ thể"
        mounted = _mounted_storage(p, kind, mounts, linked)
        if any(_under_ci(p, s) for s in storage) or _is_storage_inode(p, storage_inodes) \
                or os.path.realpath(p) in mounted:
            return "nằm trong thư mục dữ liệu của ứng dụng (STORAGE_DIR)"
        if kind == "dir" and (mounted or any(_under_ci(s, p) for s in storage)):
            return "chứa thư mục dữ liệu của ứng dụng (STORAGE_DIR) — hãy chọn thư mục dự án cụ thể"
        if kind == "dir" and _holds_leftover_clone(p, scm_bases):
            return "chứa thư mục làm việc tạm của ứng dụng"
        if _in_scm_workdir(p, scm_bases):
            return "là thư mục làm việc tạm của ứng dụng"
        for s in sens_dirs:
            if _under_ci(p, s):
                return "nằm trong vùng chứa credential"
            if kind == "dir" and _under_ci(s, p):
                return "chứa vùng chứa credential — hãy chọn thư mục dự án cụ thể"
        for e in _env_file_path():
            if _cf_parts(p) == _cf_parts(e):
                return "là file cấu hình của ứng dụng"
        if kind == "file":
            name = _norm(os.path.basename(p))
            if (name.startswith(".env") or name.endswith(".env") or name in _SENSITIVE_NAMES
                    or name.endswith(_SENSITIVE_SUFFIXES)):
                return "là file bí mật (.env/khoá/credential)"
    return None


def _public_reason(path: str, roots: list[str]) -> bool:
    """A specific reason is returned only for a path spelled below an allowed root (and without
    `..`, which would let the answer depend on what is outside the roots)."""
    return ".." not in Path(path).parts and any(_under(os.path.normpath(path), r) for r in roots)


def resolve_under_roots(path: str, roots: list[str],
                        kind: Literal["dir", "file"]) -> str:
    """Trả realpath nếu `path` tồn tại, đúng loại, nằm dưới một root và không bị deny-list;
    ngược lại PathNotAllowed.

    Thứ tự: root → deny-list → tồn tại, để câu trả lời không lộ đường dẫn ngoài root hay
    file bí mật có tồn tại hay không."""
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        raise PathNotAllowed("đường dẫn không hợp lệ")
    if not os.path.isabs(path):
        raise PathNotAllowed("phải là đường dẫn tuyệt đối")
    real = os.path.realpath(path)
    if not any(_under(real, r) for r in roots):
        raise PathNotAllowed("nằm ngoài thư mục cho phép")
    public = _public_reason(path, roots)
    reason = _deny_reason(_forms(path) + ([real] if real not in _forms(path) else []), kind)
    if reason:
        raise PathNotAllowed(reason, public)
    if kind == "dir":
        if not os.path.isdir(real):
            raise PathNotAllowed("không phải thư mục tồn tại", public)
        try:
            entry = _storage_reached_from(real)
        except _CheckIncomplete as e:
            logger.warning("[path-policy] scan of %r refused: not checked completely (%s)", real, e)
            raise PathNotAllowed("thư mục quá lớn để kiểm tra hết — hãy chọn thư mục dự án "
                                 "hẹp hơn, hoặc nhờ quản trị viên tăng PATH_CHECK_MAX_SECONDS / "
                                 "PATH_CHECK_MAX_DIRS", public) from None
        if entry:
            logger.warning("[path-policy] scan of %r refused: %r leads to the app storage",
                           real, entry)
            raise PathNotAllowed("chứa liên kết hoặc bản gắn (mount) dẫn tới thư mục dữ liệu của "
                                 "ứng dụng (STORAGE_DIR)", public)
    if kind == "file" and not os.path.isfile(real):
        raise PathNotAllowed("không phải file tồn tại", public)
    return real
