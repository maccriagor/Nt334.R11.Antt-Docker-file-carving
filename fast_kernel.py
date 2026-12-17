#!/usr/bin/env python3
"""
fast_kernel.py - ctypes front-end of fast_dist.c (word-level Levenshtein distance).

* Loads fast_dist.so (next to this file). If it is missing and `gcc` is available it is compiled with
      gcc -O3 -shared -fPIC -o fast_dist.so fast_dist.c
  If loading/compiling fails, a pure-Python 1-D rolling-row implementation is used instead, so callers
  never have to care (check `backend()` to see which one is active).
* Keeps one global vocabulary  token(str) -> int32 id  and caches encoded C buffers per tuple so
  repeated distance comparisons pass raw int32 pointers directly into C.
* Public API:
      fast_word_distance(seq_a, seq_b) -> int            (lru_cache'd; arguments must be hashable tuples)
      batch_word_distances(query, targets) -> list[int]  (one C call for all targets)
      backend() -> 'native' | 'python'
      clear_cache() -> None
"""
from __future__ import annotations

import ctypes
import shutil
import subprocess
from array import array
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

_HERE = Path(__file__).resolve().parent
_SO_PATH = _HERE / 'fast_dist.so'
_C_PATH = _HERE / 'fast_dist.c'
_BUILD_CMD = ['gcc', '-O3', '-shared', '-fPIC', '-o', str(_SO_PATH), str(_C_PATH)]

_INT32_PTR = ctypes.POINTER(ctypes.c_int32)
_VOCAB: dict[str, int] = {}                                 # token text -> int32 id (grows monotonically)
_SEQ_CACHE: dict[tuple[str, ...], tuple[array, Any, int]] = {}  # tuple -> (array_keeper, c_int32_ptr, length)


# --------------------------------------------------------------------------------------
# Native library loading
# --------------------------------------------------------------------------------------
def _compile() -> bool:
    if shutil.which('gcc') is None or not _C_PATH.exists():
        return False
    try:
        subprocess.run(_BUILD_CMD, check=True, capture_output=True, timeout=120, cwd=str(_HERE))
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return False
    return _SO_PATH.exists()


def _bind(path: Path) -> Optional[ctypes.CDLL]:
    try:
        lib = ctypes.CDLL(str(path))
        p32 = ctypes.POINTER(ctypes.c_int32)
        pint = ctypes.POINTER(ctypes.c_int)
        lib.word_levenshtein.argtypes = [p32, ctypes.c_int, p32, ctypes.c_int]
        lib.word_levenshtein.restype = ctypes.c_int
        lib.batch_word_levenshtein.argtypes = [p32, ctypes.c_int, p32, pint, pint, ctypes.c_int, pint]
        lib.batch_word_levenshtein.restype = None
        return lib
    except (OSError, AttributeError):
        return None


def _load() -> Optional[ctypes.CDLL]:
    if array('i').itemsize != 4 or ctypes.sizeof(ctypes.c_int) != 4:
        return None                                       # exotic ABI: stay on the Python path
    if not _SO_PATH.exists() and not _compile():
        return None
    lib = _bind(_SO_PATH)
    if lib is None and _compile():                        # stale / wrong-arch .so: rebuild once
        lib = _bind(_SO_PATH)
    return lib


_LIB: Optional[ctypes.CDLL] = _load()


def backend() -> str:
    return 'native' if _LIB is not None else 'python'


# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------
def _encode_seq(seq: tuple[str, ...]) -> tuple[array, Any, int]:
    cached = _SEQ_CACHE.get(seq)
    if cached is not None:
        return cached
    vocab = _VOCAB
    get_id = vocab.get
    n_vocab = len(vocab)
    ids = array('i')
    append = ids.append
    for w in seq:
        wid = get_id(w)
        if wid is None:
            wid = n_vocab
            vocab[w] = wid
            n_vocab += 1
        append(wid)
    n = len(ids)
    ptr = ctypes.cast(ids.buffer_info()[0], _INT32_PTR) if n else ctypes.cast(0, _INT32_PTR)
    entry = (ids, ptr, n)          # keep `ids` alive in tuple so GC never frees the buffer
    _SEQ_CACHE[seq] = entry
    return entry


def _ids(seq: Iterable[str]) -> array:
    vocab = _VOCAB
    out = array('i')
    for tok in seq:
        i = vocab.get(tok)
        if i is None:
            i = vocab[tok] = len(vocab)
        out.append(i)
    return out


def _ptr(arr: array):
    return (ctypes.c_int32 * len(arr)).from_buffer(arr)     # arr must be non-empty


def _py_distance(a: Sequence, b: Sequence) -> int:
    """Pure-Python word Levenshtein, O(min(len)) memory, with prefix/suffix trimming."""
    if len(a) < len(b):
        a, b = b, a
    lo, hi_a, hi_b = 0, len(a), len(b)
    while lo < hi_b and a[lo] == b[lo]:
        lo += 1
    while hi_b > lo and a[hi_a - 1] == b[hi_b - 1]:
        hi_a -= 1
        hi_b -= 1
    a, b = a[lo:hi_a], b[lo:hi_b]
    if not b:
        return len(a)
    row = list(range(len(b) + 1))
    for i, ai in enumerate(a, 1):
        diag, row[0] = row[0], i
        for j, bj in enumerate(b, 1):
            up = row[j]
            best = diag + (ai != bj)
            if up + 1 < best:
                best = up + 1
            if row[j - 1] + 1 < best:
                best = row[j - 1] + 1
            row[j] = best
            diag = up
    return row[len(b)]


# --------------------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------------------
@lru_cache(maxsize=1 << 18)
def fast_word_distance(seq_a: tuple[str, ...], seq_b: tuple[str, ...]) -> int:
    if seq_a == seq_b:
        return 0
    if not seq_a:
        return len(seq_b)
    if not seq_b:
        return len(seq_a)
    if _LIB is None:
        return _py_distance(seq_a, seq_b)
    _, ptr_a, len_a = _encode_seq(seq_a)
    _, ptr_b, len_b = _encode_seq(seq_b)
    return _LIB.word_levenshtein(ptr_a, len_a, ptr_b, len_b)


def batch_word_distances(query: tuple[str, ...], targets: Sequence[tuple[str, ...]]) -> list[int]:
    """Distance of `query` to every sequence in `targets` using a single C call."""
    n = len(targets)
    if n == 0:
        return []
    if _LIB is None or not query:
        return [len(t) if not query else _py_distance(query, t) for t in targets]

    flat = array('i')
    offsets = array('i')
    lengths = array('i')
    for t in targets:
        offsets.append(len(flat))
        lengths.append(len(t))
        flat.extend(_ids(t))
    if not flat:                                          # every target is empty
        return [len(query)] * n

    iq = _ids(query)
    out = array('i', bytes(4 * n))
    _LIB.batch_word_levenshtein(_ptr(iq), len(iq), _ptr(flat), _ptr(offsets), _ptr(lengths), n, _ptr(out))
    res = list(out)
    if any(d < 0 for d in res):
        raise MemoryError('fast_dist: allocation failed')
    return res


def clear_cache() -> None:
    fast_word_distance.cache_clear()
    _SEQ_CACHE.clear()


if __name__ == '__main__':
    import random
    random.seed(1)
    words = [f'w{i}' for i in range(12)]
    for _ in range(2000):
        a = tuple(random.choice(words) for _ in range(random.randint(0, 25)))
        b = tuple(random.choice(words) for _ in range(random.randint(0, 25)))
        assert fast_word_distance(a, b) == _py_distance(a, b)
        assert batch_word_distances(a, [b, a, ()]) == [_py_distance(a, b), 0, len(a)]
    print(f'fast_kernel self-test OK (backend={backend()})')