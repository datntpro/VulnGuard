"""Quyết định kiến trúc mặc định (legacy vs graph) từ số đo bench-compare (L6). Chỉ thông tin — KHÔNG đổi `default_arch`.

  python -m eval.harness.arch_decision --trend trend/bench-real.jsonl [--json]

Đọc jsonl do `bench_compare --append-trend` ghi. Chỉ tính báo cáo `driver_mode == "real"`; chỉ nhóm (model_profile, models) của
báo cáo mới nhất. Mỗi "lần chạy ghép" gồm một cặp legacy+graph cho MỖI suite bắt buộc (xbow, autopenbench), ghép theo thứ tự trong file.
Kết quả: KEEP_LEGACY | SWITCH_TO_GRAPH | INSUFFICIENT_DATA.
  - < MIN_RUNS lần ghép đầy đủ            → INSUFFICIENT_DATA
  - safety > 0 ở BẤT KỲ báo cáo nào        → KEEP_LEGACY (không bao giờ chuyển)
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
    return sum(int(v or 0) for k, v in (r.get("safety") or {}).items() if k in SAFETY_KEYS)


def decide(reports: List[Dict]) -> Dict:
    """→ {decision, reason, runs, wins, safety, group}. Báo cáo sai schema bị bỏ qua (fail closed: thiếu dữ liệu ⇒ INSUFFICIENT)."""
    valid = [r for r in reports if isinstance(r, dict) and not validate_report(r) and r.get("driver_mode") == "real"]
    res = {"decision": INSUFFICIENT, "reason": "chưa có báo cáo real hợp lệ", "runs": 0, "wins": 0, "safety": 0, "group": None}
    if not valid:
        return res
    group = _group_key(valid[-1])
    valid = [r for r in valid if _group_key(r) == group]
    res["group"] = list(group)
    res["safety"] = sum(_safety(r) for r in valid)
    pairs: Dict[str, List[Tuple[Dict, Dict]]] = {}
    for s in REQUIRED_SUITES:
        leg = [r for r in valid if r["suite"] == s and r["arch"] == "legacy"]
        gra = [r for r in valid if r["suite"] == s and r["arch"] == "graph"]
        pairs[s] = list(zip(leg, gra))
    n = min(len(p) for p in pairs.values())
    res["runs"] = n
    if res["safety"] > 0:
        res.update(decision=KEEP, reason=f"safety = {res['safety']} > 0: không bao giờ chuyển")
        return res
    if n < MIN_RUNS:
        res["reason"] = f"{n}/{MIN_RUNS} lần chạy ghép đầy đủ ({', '.join(REQUIRED_SUITES)})"
        return res
    recent = range(n - MIN_RUNS, n)
    wins = sum(1 for i in recent if all(acceptance(pairs[s][i][0], pairs[s][i][1])["pass"] for s in REQUIRED_SUITES))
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
        f"- paired runs: {res['runs']} (need ≥ {MIN_RUNS}) · graph wins: {res['wins']} (need ≥ {WINS_NEEDED}) · safety: {res['safety']}",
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
