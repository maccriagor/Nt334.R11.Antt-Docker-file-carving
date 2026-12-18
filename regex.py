#!/usr/bin/env python3
"""
regex_baseline.py
=================
Plain regex-only baseline (no fragmentation reassembly, no SOC scoring)
for comparing against the full Docker json-file carver across bench/*.
"""
import re
import sys
import time
from collections import Counter
from pathlib import Path

# Matches canonical Docker json-file log lines:
# {"log":"...","stream":"stdout|stderr"[,"attrs":{"tag":"..."}],"time":"YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ"}\n
DOCKER_LOG_RE = re.compile(
    rb'\{"log":"(?:[^"\\]|\\.)*","stream":"(?:stdout|stderr)"'
    rb'(?:,"attrs":\{"tag":"(?:[^"\\]|\\.)*"\})?'
    rb',"time":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z"\}\n'
)


def evaluate(img_path: Path, gt_path: Path):
    t0 = time.perf_counter()
    data = img_path.read_bytes()
    found = DOCKER_LOG_RE.findall(data)
    elapsed = time.perf_counter() - t0

    gt_lines = gt_path.read_bytes().splitlines(keepends=True)
    gt_cnt = Counter(gt_lines)
    rec_cnt = Counter(found)

    tp = sum((gt_cnt & rec_cnt).values())
    fp = len(found) - tp
    fn = len(gt_lines) - tp
    pr = (tp / len(found) * 100.0) if found else 0.0
    rr = (tp / len(gt_lines) * 100.0) if gt_lines else 0.0

    return {
        "gt": len(gt_lines),
        "rec": len(found),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "pr": pr,
        "rr": rr,
        "time": elapsed,
    }


def main():
    bench_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("bench")
    cases = [
        "1_standard",
        "2_heavy_frag",
        "3_overwritten",
        "4_multi_tenant",
        "5_adversarial_long",
    ]

    print(
        f"{'Case':<20} | {'GT':>7} | {'Rec':>7} | {'TP':>7} | {'FP':>4} | "
        f"{'FN':>5} | {'PR %':>7} | {'RR %':>7} | {'Time (s)':>8}"
    )
    print("-" * 92)

    for case in cases:
        img = bench_dir / case / "sample_disk.img"
        gt = bench_dir / case / "ground_truth.log"
        if not img.exists() or not gt.exists():
            print(f"{case:<20} | (missing files)")
            continue
        r = evaluate(img, gt)
        print(
            f"{case:<20} | {r['gt']:>7} | {r['rec']:>7} | {r['tp']:>7} | "
            f"{r['fp']:>4} | {r['fn']:>5} | {r['pr']:>6.2f}% | {r['rr']:>6.2f}% | "
            f"{r['time']:>8.3f}"
        )


if __name__ == "__main__":
    main()