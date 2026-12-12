"""Native installs support Python 3.11+, but CI runs 3.13. PEP 701 (3.12+) lets an f-string reuse its own quote
character inside a replacement field, which is a SyntaxError on 3.11. Fail the build on that pattern."""
import io
import sys
import tokenize
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DIRS = ("api", "scanner", "mcp_server", "scripts", "coworker_host")


def _delim(tok_string: str) -> str:
    s = tok_string.lstrip("rRbBuUfF")
    return s[:3] if s[:3] in ('"""', "'''") else s[:1]


def _offenders(path: Path):
    stack, bad = [], []
    for t in tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline):
        if t.type == tokenize.FSTRING_START:
            d = _delim(t.string)
            if stack and d in stack:
                bad.append(t.start[0])
            stack.append(d)
        elif t.type == tokenize.FSTRING_END:
            stack.pop()
        elif t.type == tokenize.STRING and stack and _delim(t.string) in stack:
            bad.append(t.start[0])
    return bad


@pytest.mark.skipif(sys.version_info < (3, 12), reason="3.11 itself rejects the pattern at import time")
def test_no_f_string_reuses_its_own_quotes():
    found = {}
    for d in DIRS:
        for p in (ROOT / d).rglob("*.py"):
            if "node_modules" in p.parts:
                continue
            lines = _offenders(p)
            if lines:
                found[str(p.relative_to(ROOT))] = lines
    assert not found, f"f-string reuses its quote character (SyntaxError on Python 3.11): {found}"


@pytest.mark.skipif(sys.version_info < (3, 12), reason="needs 3.12+ tokenizer")
def test_detector_flags_the_known_bad_pattern(tmp_path):
    bad = tmp_path / "b.py"
    bad.write_text('x = f"{sum(1 for v in a if v == "OPEN")}"\n')
    ok = tmp_path / "o.py"
    ok.write_text("x = f\"{sum(1 for v in a if v == 'OPEN')}\"\ny = f'''{d[\"k\"]}'''\n")
    assert _offenders(bad) == [1] and _offenders(ok) == []
