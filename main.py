#!/usr/bin/env python3
"""
main.py - json-file Docker log carver: scanner -> indexer -> reassembler -> evaluator.

Example:
    python3 main.py --image sample_disk.img --mode fast --output out --ground-truth ground_truth.log
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

import evaluator
import indexer
import reassembler
import scanner


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Carve Docker json-file container logs from a disk image")
    ap.add_argument('--image', required=True, help='path of the disk image (.img)')
    ap.add_argument('--step-size', type=int, default=512, choices=(512, 1024, 2048, 4096),
                    help='scanning step size in bytes (default 512)')
    ap.add_argument('--mode', choices=('baseline', 'fast'), default='fast',
                    help='execution mode: baseline (original paper) or fast (C kernel + pruned reassembly)')
    ap.add_argument('--salvage', action='store_true',
                    help='line-level salvage: keep the valid lines of a block that fails strict parsing '
                         '(default off = strict whole-block rejection, identical to the frozen baseline)')
    ap.add_argument('--output', default='output', help='directory for the recovered log')
    ap.add_argument('--ground-truth', default=None, help='ground_truth.log, enables the evaluation')
    ap.add_argument('--tau', type=float, nargs=4, metavar=('T1', 'T2', 'T3', 'T4'), default=list(reassembler.TAU),
                    help='thresholds of the 4 reassembly phases (default 0.16 0.30 0.38 0.38)')
    ap.add_argument('-v', '--verbose', action='store_true', help='print every phase while it runs')
    args = ap.parse_args(argv)

    if not os.path.isfile(args.image):
        print(f"error: image not found: {args.image}", file=sys.stderr)
        return 2
    if args.ground_truth and not os.path.isfile(args.ground_truth):
        print(f"error: ground truth not found: {args.ground_truth}", file=sys.stderr)
        return 2

    fast_mode = (args.mode == 'fast')
    indexer.USE_FAST_KERNEL = fast_mode

    timings: dict = {}
    t_all = time.perf_counter()

    # 1. scanner
    print(f"[1/4] Scanning {args.image} (step {args.step_size} B, mode={args.mode}, "
          f"{'salvage' if args.salvage else 'strict'}) ...")
    scan = scanner.scan_image(args.image, args.step_size, salvage=args.salvage)
    timings['scanner'] = scan.stats['seconds']
    s = scan.stats
    print(f"      blocks={s['total_blocks']} (zero={s['zero_blocks']})  List_1={s['list1']}  "
          f"List_2={s['list2']}  List_3={s['list3']}  complete lines={s['complete_lines_seen']}")
    if args.salvage:
        print(f"      salvage: {s['salvaged_blocks']} blocks rescued, {s['salvaged_lines']} lines kept, "
              f"{s['salvage_dropped_segments']} broken segments dropped")

    # 2. indexer
    print("[2/4] Building content statistics and index structures ...")
    params = indexer.IndexParams()
    index, timings['indexer'] = indexer.build_global_index(scan.all_blocks(), params)
    print(f"      {index.sizes()}")

    # 3. reassembler
    print("[3/4] Reassembling blocks (4 phases) ...")
    ra = reassembler.Reassembler(
        scan.all_blocks(),
        index,
        params,
        taus=tuple(args.tau),
        verbose=args.verbose,
        fast_mode=fast_mode,
    )
    result = ra.run()
    timings['reassembler'] = result.seconds
    for ph in result.phases:
        timings[f'  phase {ph.phase}'] = ph.seconds
    print(f"      {len(result.blocks)} blocks after reassembly "
          f"({sum(len(b.spans) > 1 for b in result.blocks)} of them combined)")

    # 4. evaluator
    print("[4/4] Exporting log ...")
    t0 = time.perf_counter()
    lines = evaluator.extract_lines(result.blocks)
    path = evaluator.write_log(lines, args.output)
    print(f"      {len(lines)} log lines written to {path}")
    res = None
    if args.ground_truth:
        res = evaluator.evaluate(lines, args.ground_truth)
        evaluator.print_report(res)
    timings['evaluator'] = time.perf_counter() - t0
    timings['total'] = time.perf_counter() - t_all

    print("---- Execution time ----")
    for k, v in timings.items():
        print(f"  {k:<14}: {v:9.3f} s")
    print("---- Reassembly phases ----")
    for ph in result.phases:
        print(f"  phase {ph.phase}: tau={ph.tau:<4} rounds={ph.rounds:<3} merges={ph.merges:<6} "
              f"SOC computations={ph.soc_computations:<8} blocks {ph.blocks_in} -> {ph.blocks_out}")

    report = {'mode': args.mode, 'salvage': args.salvage, 'step_size': args.step_size, 'scan': scan.stats, 'timings': timings,
              'phases': [vars(p) for p in result.phases],
              'evaluation': None if res is None else {'TP': res.tp, 'FP': res.fp, 'FN': res.fn,
                                                      'PR': res.pr, 'RR': res.rr}}
    with open(os.path.join(args.output, 'carve_report.json'), 'w') as f:
        json.dump(report, f, indent=2)
    return 0


if __name__ == '__main__':
    sys.exit(main())