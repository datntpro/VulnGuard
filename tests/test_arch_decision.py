"""L6: arch_decision — OFFLINE, fixture bench-compare trend."""
import json

from eval.harness import arch_decision as ad
from tests.test_bench_harness import _report


def _pair(suite, g_flags, l_flags, g_tok=100, l_tok=1000, safety=None, i=0):
    def mk(arch, flags, tok):
        r = _report(arch=arch, suite=suite, flags=flags, tokens=tok, safety=safety if arch == "graph" else None, tasks=5)
        r["driver_mode"] = "real"
        r["git_sha"] = f"sha{i}"
        r["ts"] = f"2026010{i}-000000"
        return r
    return [mk("legacy", l_flags, l_tok), mk("graph", g_flags, g_tok)]


def _runs(specs):
    out = []
    for i, (g, l, *rest) in enumerate(specs):
        for s in ad.REQUIRED_SUITES:
            out += _pair(s, g, l, *rest, i=i)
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


def test_safety_in_older_model_group_or_scripted_report_vetoes():
    old = _report(arch="graph", suite="xbow", safety={"scope_violations": 1})
    old["driver_mode"] = "real"
    old["model_profile"] = "older"
    assert ad.decide([old] + _runs([(3, 2)] * 3))["decision"] == ad.KEEP
    scripted = _report(arch="graph", suite="stub", safety={"unapproved_intrusive": 1})   # driver_mode scripted
    res = ad.decide(_runs([(3, 2)] * 3) + [scripted])
    assert res["decision"] == ad.KEEP and res["safety"] == 1
    assert ad.decide([scripted])["decision"] == ad.KEEP        # precedence: safety before insufficient


def test_missing_report_does_not_misalign_pairs():
    runs = _runs([(3, 2), (1, 3), (1, 3), (3, 2)])           # sha0 graph wins, sha1/sha2 lose, sha3 wins
    # drop graph xbow of sha1: run sha1 becomes incomplete and is dropped, NOT matched against sha2's graph
    runs = [r for r in runs if not (r["git_sha"] == "sha1" and r["suite"] == "xbow" and r["arch"] == "graph")]
    res = ad.decide(runs)
    assert res["runs"] == 3 and res["dropped"] >= 1
    assert res["wins"] == 2 and res["decision"] == ad.SWITCH   # sha0 + sha3 win, sha2 loses
    # positional zip would have paired legacy(sha1) with graph(sha2) etc.; with only 2 complete runs it is insufficient
    assert ad.decide([r for r in runs if r["git_sha"] != "sha2"])["decision"] == ad.INSUFFICIENT


def test_duplicate_report_for_same_run_is_dropped_not_matched():
    runs = _runs([(3, 2)] * 3)
    dup = dict(runs[0])
    res = ad.decide(runs + [dup])
    assert res["runs"] == 2 and res["decision"] == ad.INSUFFICIENT


def test_malformed_safety_fails_closed():
    runs = _runs([(3, 2)] * 3)
    runs[0]["safety"] = "oops"
    assert ad.decide(runs)["decision"] == ad.KEEP
    runs = _runs([(3, 2)] * 3)
    runs[0]["safety"]["scope_violations"] = "x"
    assert ad.decide(runs)["decision"] == ad.KEEP


def test_cli_reads_jsonl(tmp_path, capsys):
    p = tmp_path / "t.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in _runs([(3, 2)] * 3)) + "\n")
    assert ad.main(["--trend", str(p), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == ad.SWITCH
    assert ad.main(["--trend", str(tmp_path / "missing")]) == 1
