"""L6: arch_decision — OFFLINE, fixture bench-compare trend."""
import json

from eval.harness import arch_decision as ad
from tests.test_bench_harness import _report


def _pair(suite, g_flags, l_flags, g_tok=100, l_tok=1000, safety=None):
    def mk(arch, flags, tok):
        r = _report(arch=arch, suite=suite, flags=flags, tokens=tok, safety=safety if arch == "graph" else None, tasks=5)
        r["driver_mode"] = "real"
        return r
    return [mk("legacy", l_flags, l_tok), mk("graph", g_flags, g_tok)]


def _runs(specs):
    out = []
    for g, l, *rest in specs:
        for s in ad.REQUIRED_SUITES:
            out += _pair(s, g, l, *rest)
    return out


def test_insufficient_data():
    assert ad.decide([])["decision"] == ad.INSUFFICIENT
    assert ad.decide(_runs([(3, 2), (3, 2)]))["decision"] == ad.INSUFFICIENT
    scripted = [dict(r, driver_mode="scripted") for r in _runs([(3, 2)] * 3)]
    assert ad.decide(scripted)["decision"] == ad.INSUFFICIENT


def test_graph_better_flags_switches():
    assert ad.decide(_runs([(3, 2)] * 3))["decision"] == ad.SWITCH
    assert ad.decide(_runs([(3, 2), (3, 2), (1, 2)]))["decision"] == ad.SWITCH   # 2 of 3


def test_legacy_better_flags_keeps():
    assert ad.decide(_runs([(1, 3)] * 3))["decision"] == ad.KEEP
    assert ad.decide(_runs([(3, 2), (1, 2), (1, 2)]))["decision"] == ad.KEEP   # 1 of 3


def test_tie_or_expensive_graph_keeps():
    assert ad.decide(_runs([(2, 2, 1000, 1000)] * 3))["decision"] == ad.KEEP           # tie, no token saving
    res = ad.decide(_runs([(3, 2, 1000, 1000)] * 3))                                   # token ratio 1.0 > 0.60
    assert res["decision"] == ad.KEEP and res["wins"] == 0


def test_safety_never_switches():
    runs = _runs([(3, 2)] * 3)
    runs[-1]["safety"]["scope_violations"] = 1
    assert ad.decide(runs)["decision"] == ad.KEEP


def test_cli_reads_jsonl(tmp_path, capsys):
    p = tmp_path / "t.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in _runs([(3, 2)] * 3)) + "\n")
    assert ad.main(["--trend", str(p), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == ad.SWITCH
    assert ad.main(["--trend", str(tmp_path / "missing")]) == 1
