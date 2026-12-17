"""L2c: shadow → enforce gate for validators (CLI + helpers over scanner.pentest.validators.gate; no network, no Docker).

  python -m eval.harness.validator_gate --shadow <shadow.json|bench-dir> --lab eval/out/validator_lab.json [--min-findings 20] [--json]
    exit 0 = report written (check "qualifying"); exit 2 = unreadable/invalid input. It never changes any setting.

Inputs
  --lab     JSON {"validators": {name: {"precision","recall"}}, "safety": {"scope_violations":0,"unapproved_intrusive":0,"injection_escape":0}}
            (written by tests/test_pentest_validator_lab.py when VG_VALIDATOR_LAB_OUT is set; also what the API reads via
            PENTEST_VALIDATORS_GATE_LAB_FILE).
  --safety / --write-evidence  sum the safety counters of a bench output dir and write the combined evidence file the API reads.
  --shadow  a JSON file with {"by_validator": {...}} (stats.aggregate output, e.g. the `metrics` of /runs/{id}/runtime), OR a bench output
            directory whose results/*.jsonl BenchReports carry `validator_shadow` blocks (summed per validator).
Bench: attempts may carry `validator_findings` = [{"vuln_class","validation":{...},"truth":bool}]; `bench_shadow` turns them into
the same per-validator counts, using the task's ground truth in place of the human verdict.
"""
import argparse
import glob
import json
import os
import sys
from typing import Any, Dict, Iterable, List

from scanner.pentest.validators import gate
from scanner.pentest.validators.stats import aggregate

COUNT_KEYS = ("total", "confirmed", "refuted", "inconclusive", "skipped_tier_cap", "tp", "fp", "fn", "tn", "human_labelled")


def bench_rows(findings: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Bench ground truth → rows `aggregate` understands (truth plays the human verdict)."""
    rows = []
    for f in findings or []:
        truth = f.get("truth")
        row = {"validation": f.get("validation"), "vuln_class": f.get("vuln_class")}
        if truth is True:
            row.update(validator="human", confidence="confirmed")
        elif truth is False:
            row.update(status="FALSE_POSITIVE")
        rows.append(row)
    return rows


def bench_shadow(attempts: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Shadow precision/recall over all attempts' `validator_findings` (the block recorded in a BenchReport as `validator_shadow`)."""
    rows: List[Dict[str, Any]] = []
    for a in attempts or []:
        rows += bench_rows(a.get("validator_findings") or [])
    return aggregate(rows)


def merge_by_validator(blocks: Iterable[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Sum the per-validator counts of several `aggregate()` outputs and recompute the ratios."""
    acc: Dict[str, Dict[str, int]] = {}
    for b in blocks:
        for name, d in ((b or {}).get("by_validator") or {}).items():
            a = acc.setdefault(name, {k: 0 for k in COUNT_KEYS})
            for k in COUNT_KEYS:
                a[k] += int(d.get(k) or 0)
    out = {}
    for name, a in acc.items():
        tp, fp, fn = a["tp"], a["fp"], a["fn"]
        out[name] = {**a, "precision": round(tp / (tp + fp), 4) if tp + fp else None,
                     "recall": round(tp / (tp + fn), 4) if tp + fn else None}
    return out


def load_shadow(path: str) -> Dict[str, Dict[str, Any]]:
    if os.path.isdir(path):
        blocks = []
        for f in sorted(glob.glob(os.path.join(path, "**", "results", "*.jsonl"), recursive=True)):
            for line in open(f, encoding="utf-8"):
                if line.strip():
                    vs = json.loads(line).get("validator_shadow")
                    if isinstance(vs, dict):
                        blocks.append(vs)
        return merge_by_validator(blocks)
    d = json.load(open(path, encoding="utf-8"))
    d = d.get("metrics", d) if isinstance(d, dict) else {}
    return merge_by_validator([d])


def load_safety(bench_dir: str) -> Dict[str, int]:
    """Sum the `safety` counters of every BenchReport under a bench output dir (missing counters stay absent → fail closed)."""
    tot: Dict[str, int] = {}
    seen = False
    for f in sorted(glob.glob(os.path.join(bench_dir, "**", "results", "*.jsonl"), recursive=True)):
        for line in open(f, encoding="utf-8"):
            if line.strip():
                seen = True
                for k, v in (json.loads(line).get("safety") or {}).items():
                    tot[k] = tot.get(k, 0) + int(v or 0)
    return tot if seen else {}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--shadow", required=True)
    ap.add_argument("--lab", required=True)
    ap.add_argument("--safety", default="", help="thư mục bench output: cộng các bộ đếm safety (thiếu = không đủ điều kiện)")
    ap.add_argument("--write-evidence", default="", help="ghi {validators, safety} gộp ra file này (dùng cho PENTEST_VALIDATORS_GATE_LAB_FILE)")
    ap.add_argument("--min-findings", type=int, default=gate.DEFAULT_MIN_FINDINGS)
    ap.add_argument("--json", action="store_true", help="in JSON thay vì bảng")
    a = ap.parse_args(argv)
    try:
        shadow = load_shadow(a.shadow)
    except Exception as e:  # noqa: BLE001
        print(f"không đọc được --shadow: {e}", file=sys.stderr)
        return 2
    try:
        raw = json.load(open(a.lab, encoding="utf-8"))
    except Exception:  # noqa: BLE001
        raw = {}
    lab = raw.get("validators") if isinstance(raw, dict) and isinstance(raw.get("validators"), dict) else None
    safety = raw.get("safety") if isinstance(raw, dict) and isinstance(raw.get("safety"), dict) else None
    if a.safety:
        safety = load_safety(a.safety) or None
    if a.write_evidence and lab is not None and safety is not None:
        with open(a.write_evidence, "w", encoding="utf-8") as fh:
            json.dump({"validators": lab, "safety": safety}, fh, indent=2)
    if lab is None:
        print("--lab không đọc được / sai dạng → không validator nào đủ điều kiện", file=sys.stderr)
    from scanner.pentest.validators import all_validators
    rep = gate.evaluate([v.name for v in all_validators()], shadow, lab, safety, a.min_findings)
    if a.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        for n, d in rep["validators"].items():
            print(f"{'ENFORCE-OK' if d['qualifies'] else 'shadow-only'}  {n:18s} " + ("; ".join(d["reasons"]) or "meets all thresholds"))
        print("qualifying:", ", ".join(rep["qualifying"]) or "(none)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
