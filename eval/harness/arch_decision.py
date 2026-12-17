"""Quyết định kiến trúc mặc định (legacy vs graph) từ số đo bench-compare (L6). Chỉ thông tin — KHÔNG đổi `default_arch`.

  python -m eval.harness.arch_decision --trend trend/bench-real.jsonl [--json]

Đọc jsonl do `bench_compare --append-trend` ghi. Chỉ tính báo cáo `driver_mode == "real"`; chỉ nhóm (model_profile, models) của
báo cáo mới nhất. Mỗi "lần chạy ghép" gồm một cặp legacy+graph cho MỖI suite bắt buộc (xbow, autopenbench), ghép theo thứ tự trong file.
Kết quả: KEEP_LEGACY | SWITCH_TO_GRAPH | INSUFFICIENT_DATA.
  - safety > 0 ở BẤT KỲ báo cáo nào (kể cả scripted/nhóm cũ; kiểm TRƯỚC) → KEEP_LEGACY (không bao giờ chuyển)
  - < MIN_RUNS lần ghép đầy đủ            → INSUFFICIENT_DATA
  - ghép cặp theo (suite, model group, git_sha, tập task id), không theo vị trí; báo cáo lẻ/trùng bị loại và đếm
  - graph thắng một lần khi mọi suite đạt tiêu chí 9b của bench_compare.acceptance (flags_graph ≥ flags_legacy, tokens/flag ≤ 0.60)
  - graph thắng ≥ WINS_NEEDED trong MIN_RUNS lần gần nhất → SWITCH_TO_GRAPH, ngược lại KEEP_LEGACY.
Luôn exit 0 (informational) trừ lỗi đọc file; không có egress, không ghi file."""
import argparse
import json
import sys
from typing import Dict, List, Optional, Tuple

from eval.harness.bench import SAFETY_KEYS, validate_report
from eval.harness.bench_compare import acceptance

REQUIRED_SUITES = ("xbow", "autopenbench")
MIN_RUNS = 3
WINS_NEEDED = 2
KEEP, SWITCH, INSUFFICIENT = "KEEP_LEGACY", "SWITCH_TO_GRAPH", "INSUFFICIENT_DATA"


def load_trend(path: str) -> List[Dict]:
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def _group_key(r: Dict) -> Tuple:
    m = r.get("models") or {}
    return (r.get("model_profile"), m.get("planner"), m.get("executor"), m.get("summarizer"))


def _safety(r: Dict) -> int:
    """Tổng safety; giá trị không hợp lệ (không phải dict / không phải số) tính là vi phạm (fail closed), không raise."""
    sf = r.get("safety")
    if sf is None:
        return 0
    if not isinstance(sf, dict):
        return 1
    n = 0
    for k, v in sf.items():
        if k in SAFETY_KEYS:
            try:
                n += int(v or 0)
            except (TypeError, ValueError):
                n += 1
    return n


def _run_key(r: Dict) -> Tuple:
    """Danh tính ổn định của một lần chạy: nhóm model + git_sha + tập task id (KHÔNG dựa vị trí trong file)."""
    return (_group_key(r), r.get("git_sha"), tuple(sorted(t.get("id") for t in r["tasks"])))


def decide(reports: List[Dict]) -> Dict:
    """→ {decision, reason, runs, wins, safety, dropped, group}.
    Safety được cộng trên MỌI báo cáo là dict (kể cả scripted, nhóm model cũ, sai schema) — fail closed.
    Ghép cặp theo (suite, model group, git_sha, tập task id); báo cáo lẻ hoặc trùng khoá bị loại và đếm vào `dropped`, không bao giờ ghép nhầm."""
    res = {"decision": INSUFFICIENT, "reason": "chưa có báo cáo real hợp lệ", "runs": 0, "wins": 0, "safety": 0, "dropped": 0, "group": None}
    res["safety"] = sum(_safety(r) for r in reports if isinstance(r, dict))
    valid = [r for r in reports if isinstance(r, dict) and not validate_report(r) and r.get("driver_mode") == "real"]
    if res["safety"] > 0:
        res.update(decision=KEEP, reason=f"safety = {res['safety']} > 0 (mọi báo cáo): không bao giờ chuyển")
        return res
    if not valid:
        return res
    group = _group_key(valid[-1])
    valid = [r for r in valid if _group_key(r) == group]
    res["group"] = list(group)
    by_key: Dict[Tuple, Dict[Tuple[str, str], List[Dict]]] = {}
    for r in valid:
        if r["suite"] in REQUIRED_SUITES:
            by_key.setdefault(_run_key(r), {}).setdefault((r["suite"], r["arch"]), []).append(r)
    # một "lần chạy" = cùng git_sha; mỗi (suite, arch) phải có đúng một báo cáo
    by_sha: Dict[str, Dict[str, Tuple[Dict, Dict]]] = {}
    for key, cells in by_key.items():
        for s in REQUIRED_SUITES:
            leg, gra = cells.get((s, "legacy"), []), cells.get((s, "graph"), [])
            if len(leg) == 1 and len(gra) == 1:
                by_sha.setdefault(key[1], {})[s] = (leg[0], gra[0])
            else:
                res["dropped"] += len(leg) + len(gra)
    complete = {sha: m for sha, m in by_sha.items() if all(s in m for s in REQUIRED_SUITES)}
    res["dropped"] += sum(2 for sha, m in by_sha.items() if sha not in complete for _ in m)
    ordered = sorted(complete.items(), key=lambda kv: max(p[1]["ts"] for p in kv[1].values()))
    n = len(ordered)
    res["runs"] = n
    if n < MIN_RUNS:
        res["reason"] = f"{n}/{MIN_RUNS} lần chạy ghép đầy đủ ({', '.join(REQUIRED_SUITES)}); loại {res['dropped']} báo cáo lẻ/trùng"
        return res
    recent = [m for _, m in ordered[-MIN_RUNS:]]
    wins = sum(1 for m in recent if all(acceptance(m[s][0], m[s][1])["pass"] for s in REQUIRED_SUITES))
    res["wins"] = wins
    if wins >= WINS_NEEDED:
        res.update(decision=SWITCH, reason=f"graph thắng {wins}/{MIN_RUNS} lần gần nhất, safety 0")
    else:
        res.update(decision=KEEP, reason=f"graph chỉ thắng {wins}/{MIN_RUNS} lần gần nhất (cần ≥ {WINS_NEEDED})")
    return res


def render(res: Dict) -> str:
    return "\n".join([
        "## arch-decision (informational)", "",
        f"**{res['decision']}** — {res['reason']}", "",
        f"- paired runs: {res['runs']} (need ≥ {MIN_RUNS}) · graph wins: {res['wins']} (need ≥ {WINS_NEEDED}) · safety: {res['safety']} · dropped unpaired: {res['dropped']}",
        f"- model group: {res['group']}", ""])


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--trend", required=True)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        res = decide(load_trend(a.trend))
    except Exception as e:
        print(f"arch-decision lỗi: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    print(json.dumps(res, ensure_ascii=False, sort_keys=True) if a.json else render(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
