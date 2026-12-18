#!/usr/bin/env python3
"""
compare_salvage.py - controlled ablation: strict whole-block rejection vs --salvage, same images.

Usage (from the repo folder that holds main.py):
    python3 compare_salvage.py --root samples --cases 2_heavy_frag 3_overwritten 5_adversarial_long \
        --step-sizes 4096 1024 512 --mode fast

--root is the --outdir of generate_sample.py (one sub-folder per case, each with *.img and ground_truth.log).
Every run writes to its own folder under --work, so nothing is overwritten.
"""
import argparse, glob, json, os, subprocess, sys

def find(case_dir, pattern, label):
    hits = sorted(glob.glob(os.path.join(case_dir, pattern)))
    if not hits:
        sys.exit(f"error: no {label} ({pattern}) in {case_dir}")
    return hits[0]

def run(img, gt, step, mode, salvage, out):
    cmd = [sys.executable, 'main.py', '--image', img, '--ground-truth', gt, '--step-size', str(step),
           '--mode', mode, '--output', out]
    if salvage:
        cmd.append('--salvage')
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    with open(os.path.join(out, 'carve_report.json')) as f:
        return json.load(f)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', required=True)
    ap.add_argument('--cases', nargs='+', default=['2_heavy_frag', '3_overwritten', '5_adversarial_long'])
    ap.add_argument('--step-sizes', type=int, nargs='+', default=[4096])
    ap.add_argument('--mode', choices=('baseline', 'fast'), default='fast')
    ap.add_argument('--work', default='salvage_runs')
    a = ap.parse_args()

    rows = []
    for case in a.cases:
        d = os.path.join(a.root, case)
        img, gt = find(d, '*.img', 'image'), find(d, 'ground_truth.log', 'ground truth')
        for step in a.step_sizes:
            for salv in (False, True):
                out = os.path.join(a.work, case, f"step{step}_{'salvage' if salv else 'strict'}")
                os.makedirs(out, exist_ok=True)
                r = run(img, gt, step, a.mode, salv, out)
                ev, sc = r['evaluation'], r['scan']
                rows.append((case, step, 'salvage' if salv else 'strict', ev['PR'], ev['RR'],
                             ev['TP'], ev['FP'], ev['FN'], sc['complete_lines_seen'],
                             sc.get('salvaged_blocks', 0), r['timings']['total']))
                print(f"done {case} step={step} {'salvage' if salv else 'strict'}", file=sys.stderr)

    print("| case | step | mode | PR % | RR % | TP | FP | FN | lines seen | blocks rescued | total s |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        print(f"| {r[0]} | {r[1]} | {r[2]} | {r[3]:.2f} | {r[4]:.2f} | {r[5]} | {r[6]} | {r[7]} | {r[8]} | {r[9]} | {r[10]:.1f} |")
    print("\n| case | step | dRR (pp) | dPR (pp) | extra TP | extra FP | time x |")
    print("|---|---|---|---|---|---|---|")
    for i in range(0, len(rows), 2):
        s, v = rows[i], rows[i + 1]
        print(f"| {s[0]} | {s[1]} | {v[4]-s[4]:+.2f} | {v[3]-s[3]:+.2f} | {v[5]-s[5]:+d} | {v[6]-s[6]:+d} | {v[10]/s[10]:.2f} |")

if __name__ == '__main__':
    main()
