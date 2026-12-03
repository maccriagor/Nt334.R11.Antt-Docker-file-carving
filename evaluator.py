#!/usr/bin/env python3
"""
evaluator.py - Export recovered log lines and evaluate them (paper section 4.1).

    PR = TP / (TP + FP) * 100%      (26)
    RR = TP / (TP + FN) * 100%      (27)

Lines are compared as multisets (a line that occurs twice in the ground truth must be recovered twice).
"""
from __future__ import annotations

import os
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Optional


def extract_lines(blocks: Iterable) -> list:
    """All complete json-file log lines of the (reassembled) blocks, in block order."""
    out = []
    for b in blocks:
        out.extend(b.lines)
    return out


def write_log(lines: Iterable[bytes], out_dir: str, name: str = 'recovered.log') -> str:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, name)
    with open(path, 'wb') as f:
        for ln in lines:
            f.write(ln)
    return path


@dataclass
class EvalResult:
    tp: int
    fp: int
    fn: int
    recovered: int
    truth: int

    @property
    def pr(self) -> float:
        return 100.0 * self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 0.0

    @property
    def rr(self) -> float:
        return 100.0 * self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 0.0


def _norm(line: bytes) -> bytes:
    return line.rstrip(b'\r\n')


def evaluate(recovered: Iterable[bytes], ground_truth_path: str) -> EvalResult:
    with open(ground_truth_path, 'rb') as f:
        truth = Counter(_norm(ln) for ln in f if _norm(ln))
    got = Counter(_norm(ln) for ln in recovered if _norm(ln))
    tp = sum(min(c, truth[k]) for k, c in got.items() if k in truth)
    n_got, n_truth = sum(got.values()), sum(truth.values())
    return EvalResult(tp=tp, fp=n_got - tp, fn=n_truth - tp, recovered=n_got, truth=n_truth)


def print_report(res: EvalResult) -> None:
    print("---- Evaluation against ground truth ----")
    print(f"  Ground-truth lines     : {res.truth}")
    print(f"  Recovered lines        : {res.recovered}")
    print(f"  TP (correct lines)     : {res.tp}")
    print(f"  FP (wrong lines)       : {res.fp}")
    print(f"  FN (missed lines)      : {res.fn}")
    print(f"  Precision Rate (PR)    : {res.pr:.2f}%")
    print(f"  Recall Rate (RR)       : {res.rr:.2f}%")
