#!/usr/bin/env python3
"""
reassembler.py - Reassembly of fragmented data blocks (paper section 3.4, Algorithm 1).

* SOC / SOCCalculator : smoothness of combination, 18 components in 3 groups (Eq. 8-23).
                        Kept separate from the phase logic so it can be replaced / optimised.
* phase*_pairs        : candidate generators of the 4 phases. `phase4_pairs` is a plug-in point:
                        pass another generator to Reassembler(phase4_pairs=...) to speed phase 4 up.
* Reassembler         : loop of 4 phases, thresholds tau1..tau4, conflict solving by voting per group.

Fast mode (Reassembler(fast_mode=True), the default) applies four optimisations; fast_mode=False reproduces the
original baseline behaviour exactly:
  a) boundary-window fb/sb statistics in SOCCalculator (last / first 50 lines only, cached per block),
  b) no duplicate tokenisation in build_evidence(),
  c) fast_phase3_pairs(): candidates bucketed by block attributes and pruned by timestamp order,
  d) fast_phase4_pairs(): same pruning for structured pairs + cheap seam gate for unstructured blocks.

Notes on undefined smoothness values: a component is "not applicable" (None) when the combination
creates no object of that kind (e.g. a cut inside the footer creates no new word) or when the block
holds no statistics of that kind. The paper sets the WS/SS of "no new word/sentence" to 0; this is kept
for combinations cut inside the content. For a cut outside the content only the neighbouring-message
smoothness (new adjacency between two log lines) exists; the other components are excluded from the mean.
"""
from __future__ import annotations

import time
from bisect import bisect_left
from dataclasses import dataclass, field, replace
from functools import lru_cache, partial
from typing import Callable, Iterable, Iterator, Optional

from indexer import (ContentIndex, IndexParams, build_block_index, sentence_spans, tokenize)
from scanner import (HEADER, LINE_RE, DataBlock, Discriminator, Junction, first_unescaped_quote, ts_key)

TAU = (0.16, 0.30, 0.38, 0.38)          # tau_1 .. tau_4 from the paper

FB_SB_WINDOW = 50                       # fast mode: lines indexed at the boundary of fb (tail) / sb (head)
SEAM_TOKENS = 6                         # fast phase 4: tokens looked at on each side of a seam
SEAM_BYTES = 512                        # fast phase 4: bytes of the boundary line that are tokenised
SEAM_JOIN_CHECK = True                  # fast phase 4: also accept a seam whose joined boundary word is known


# --------------------------------------------------------------------------------------
# Smoothness of combination
# --------------------------------------------------------------------------------------
@dataclass
class SOC:
    """SOC = {SOW, SOS, SOM}; every set holds 6 values (Eq. 9-11), None = not applicable:
    (X_all, NX_all, X_fb, NX_fb, X_sb, NX_sb) with X = WS / SS / MS."""
    sow: tuple
    sos: tuple
    som: tuple

    @property
    def groups(self) -> tuple:
        return (self.sow, self.sos, self.som)

    def mean(self) -> float:
        """meanSOC (Eq. 25): mean over the groups of the mean of their available smoothnesses.
        No evidence at all (pure structural combination) -> 1.0."""
        gm = []
        for g in self.groups:
            v = [x for x in g if x is not None]
            if v:
                gm.append(sum(v) / len(v))
        return sum(gm) / len(gm) if gm else 1.0


@dataclass
class Evidence:
    """New objects created by a combination (independent from the statistics scope)."""
    word_level: bool = False
    sent_level: bool = False
    msg_level: bool = False
    words: list = field(default_factory=list)          # (text, prefix part from fb, suffix part from sb)
    word_pairs: list = field(default_factory=list)
    sents: list = field(default_factory=list)
    sent_pairs: list = field(default_factory=list)
    msg: Optional[tuple] = None
    msg_pairs: list = field(default_factory=list)


@lru_cache(maxsize=1 << 16)
def _msg_of_line(line: bytes, max_words: int) -> tuple:
    m = LINE_RE.match(line)
    if m is None:
        return ()
    return tuple(t.text for t in tokenize(m.group('log').decode('utf-8', 'replace')))[:max_words]


def _new_and_pairs(ci, li, ri, cut, n, ol, orr, pay, cap):
    """New items (present in the combined sequence but in neither separate part) and the new
    neighbouring pairs around them (paper: (w0,w1) ... (wN,wN+1))."""
    known = {(x.start, x.end, pay(x)) for x in li} | {(x.start + cut, x.end + cut, pay(x)) for x in ri}

    def edge(x):
        return (ol and x.start == 0) or (orr and x.end == n)

    new = [i for i, x in enumerate(ci) if (x.start, x.end, pay(x)) not in known and not edge(x)][:cap]
    pairs = []
    if new:
        for k in range(new[0] - 1, new[-1] + 1):
            if k >= 0 and k + 1 < len(ci) and not edge(ci[k]) and not edge(ci[k + 1]):
                pairs.append((pay(ci[k]), pay(ci[k + 1])))
    elif li and ri:
        l, r = li[-1], ri[0]
        if not (ol and l.start == 0) and not (orr and r.end + cut == n):
            pairs.append((pay(l), pay(r)))
    return new, pairs


def build_evidence(a: DataBlock, b: DataBlock, jn: Junction, max_words: int,
                   reuse_tokens: bool = False) -> Evidence:
    """reuse_tokens=True (fast mode): sentence spans of the two parts reuse the already tokenised tl / tr."""
    ev = Evidence()
    if jn.kind == 'boundary':
        if a.lines and b.lines:
            ev.msg_pairs = [(_msg_of_line(a.lines[-1], max_words), _msg_of_line(b.lines[0], max_words))]
        return ev
    j, ol, orr = jn.j, False, False
    prev = nxt = None
    if jn.kind == 'line':
        m = LINE_RE.fullmatch(j)
        s, e = m.start('log'), m.end('log')
        if not (s < jn.cut < e):                        # cut outside the content: structural junction
            if b.lines:
                x = tuple(t.text for t in tokenize(j[s:e].decode('utf-8', 'replace')))[:max_words]
                ev.msg_pairs = [(x, _msg_of_line(b.lines[0], max_words))]
            return ev
        content, cut_b = j[s:e], jn.cut - s
        prev = _msg_of_line(a.lines[-1], max_words) if a.lines else None
        nxt = _msg_of_line(b.lines[0], max_words) if b.lines else None
        ev.msg_level = True
    elif jn.kind == 'head':
        s = len(HEADER)
        if jn.cut <= s:
            return ev
        content, cut_b, orr = j[s:], jn.cut - s, True
    else:                                               # 'tail'
        e = first_unescaped_quote(j)
        content = j if e == -1 else j[:e]
        cut_b, ol = jn.cut, True
        if cut_b >= len(content):
            return ev
    text = content.decode('utf-8', 'replace')
    cut = len(content[:cut_b].decode('utf-8', 'ignore'))
    n = len(text)
    tc, tl, tr = tokenize(text), tokenize(text[:cut]), tokenize(text[cut:])
    ev.word_level = ev.sent_level = True

    new, pairs = _new_and_pairs(tc, tl, tr, cut, n, ol, orr, lambda x: x.text, 3)
    for i in new:
        t = tc[i]
        rel = min(max(cut - t.start, 0), len(t.text))
        ev.words.append((t.text, t.text[:rel], t.text[rel:]))
    ev.word_pairs = pairs

    if reuse_tokens:
        sc, sl, sr = sentence_spans(tc), sentence_spans(tl), sentence_spans(tr)
    else:
        sc, sl, sr = sentence_spans(tc), sentence_spans(tokenize(text[:cut])), sentence_spans(tokenize(text[cut:]))
    new, pairs = _new_and_pairs(sc, sl, sr, cut, n, ol, orr, lambda x: x.words, 2)
    ev.sents = [sc[i].words for i in new]
    ev.sent_pairs = pairs

    if ev.msg_level:
        x = tuple(t.text for t in tc)[:max_words]
        ev.msg = x
        if prev:
            ev.msg_pairs.append((prev, x))
        if nxt:
            ev.msg_pairs.append((x, nxt))
    return ev


def _mean(vals) -> Optional[float]:
    if any(v is None for v in vals) or not vals:
        return None
    return sum(vals) / len(vals)


def _score(ev: Evidence, idx: Optional[ContentIndex]) -> tuple:
    """(WS, NWS, SS, NSS, MS, NMS) of the evidence measured against one statistics scope."""
    if idx is None or idx.is_empty:
        return (None,) * 6
    ws = nws = ss = nss = ms = nms = None
    if ev.word_level:
        if ev.words:
            sw = []
            for text, pre, suf in ev.words:
                fw = idx.fw(text)
                pop = 0.0 if idx.fp(pre) == 0 else fw / idx.fp(pre)
                pos = 0.0 if idx.fs(suf) == 0 else fw / idx.fs(suf)
                sw.append(min(1.0, pop if not suf else (pos if not pre else (pop + pos) / 2)))
            ws = sum(sw) / len(sw)
        else:
            ws = 0.0
        snw = []
        for w1, w2 in ev.word_pairs:
            f = idx.fnw(w1, w2)
            pf = 0.0 if idx.ffw(w1) == 0 else f / idx.ffw(w1)
            ps = 0.0 if idx.fsw(w2) == 0 else f / idx.fsw(w2)
            snw.append(min(1.0, (pf + ps) / 2))
        nws = sum(snw) / len(snw) if snw else None
    if ev.sent_level:
        ss = _mean([idx.similarity('sent', s) for s in ev.sents]) if ev.sents else 0.0
        nss = _mean([idx.similarity('sent_pair', p) for p in ev.sent_pairs]) if ev.sent_pairs else None
    if ev.msg is not None:
        ms = idx.similarity('msg', ev.msg)
    if ev.msg_pairs:
        nms = _mean([idx.similarity('msg_pair', p) for p in ev.msg_pairs])
    return (ws, nws, ss, nss, ms, nms)


class SOCCalculator:
    """Computes the 18 smoothnesses of a combination. Statistics scopes: all identified blocks (all),
    the first block (fb) and the second block (sb) of the combination."""

    def __init__(self, index_all: ContentIndex, params: Optional[IndexParams] = None,
                 fast_mode: bool = False):
        self.index_all = index_all
        self.params = params or IndexParams()
        self.fast_mode = fast_mode
        self._block_idx: dict = {}            # uid -> full index; (uid, 'tail') / (uid, 'head') -> window index
        self.computations = 0

    def block_index(self, blk: DataBlock) -> ContentIndex:
        idx = self._block_idx.get(blk.uid)
        if idx is None:
            idx = self._block_idx[blk.uid] = build_block_index(blk, self.params)
        return idx

    def block_index_tail(self, blk: DataBlock, window: int = FB_SB_WINDOW) -> ContentIndex:
        """Index of the last `window` lines only (statistics scope of the first block, fb)."""
        key = (blk.uid, 'tail')
        idx = self._block_idx.get(key)
        if idx is None:
            if len(blk.lines) <= window:                  # nothing to cut: share the full-block index
                idx = self.block_index(blk)
            else:
                idx = build_block_index(replace(blk, lines=blk.lines[-window:]), self.params)
            self._block_idx[key] = idx
        return idx

    def block_index_head(self, blk: DataBlock, window: int = FB_SB_WINDOW) -> ContentIndex:
        """Index of the first `window` lines only (statistics scope of the second block, sb)."""
        key = (blk.uid, 'head')
        idx = self._block_idx.get(key)
        if idx is None:
            if len(blk.lines) <= window:
                idx = self.block_index(blk)
            else:
                idx = build_block_index(replace(blk, lines=blk.lines[:window]), self.params)
            self._block_idx[key] = idx
        return idx

    def forget(self, uid: int) -> None:
        self._block_idx.pop(uid, None)
        self._block_idx.pop((uid, 'tail'), None)
        self._block_idx.pop((uid, 'head'), None)

    def compute(self, a: DataBlock, b: DataBlock, jn: Junction) -> SOC:
        self.computations += 1
        ev = build_evidence(a, b, jn, self.params.max_words, reuse_tokens=self.fast_mode)
        s_all = _score(ev, self.index_all)
        if self.fast_mode:
            s_fb = _score(ev, self.block_index_tail(a))
            s_sb = _score(ev, self.block_index_head(b))
        else:
            s_fb = _score(ev, self.block_index(a))
            s_sb = _score(ev, self.block_index(b))
        # order inside each set: X_all, NX_all, X_fb, NX_fb, X_sb, NX_sb  (X in word, sentence, message)
        def group(i):
            return (s_all[i], s_all[i + 1], s_fb[i], s_fb[i + 1], s_sb[i], s_sb[i + 1])
        return SOC(group(0), group(2), group(4))


# --------------------------------------------------------------------------------------
# Edges, voting
# --------------------------------------------------------------------------------------
@dataclass(eq=False)
class Edge:
    a: DataBlock
    b: DataBlock
    jn: Junction
    soc: SOC
    mean: float


def _group_vote(g1: tuple, g2: tuple) -> Optional[str]:
    w1 = w2 = comparable = 0
    for x, y in zip(g1, g2):
        if x is None or y is None:
            continue
        comparable += 1
        if x > y + 1e-9:
            w1 += 1
        elif y > x + 1e-9:
            w2 += 1
    if not comparable:
        return None
    return 'first' if w1 > w2 else ('second' if w2 > w1 else 'tie')


def vote(e1: Edge, e2: Edge) -> str:
    """Voting by groups (SOW, SOS, SOM): returns 'drop_first', 'drop_second' or 'drop_both'."""
    res = [_group_vote(x, y) for x, y in zip(e1.soc.groups, e2.soc.groups)]
    voters = [r for r in res if r is not None]
    if not voters:                                   # no comparable smoothness: best meanSOC survives
        return 'drop_second' if e1.mean >= e2.mean else 'drop_first'
    f, s = voters.count('first'), voters.count('second')
    if f > s:
        return 'drop_second'
    if s > f:
        return 'drop_first'
    return 'drop_both'


# --------------------------------------------------------------------------------------
# Candidate generators of the four phases
# --------------------------------------------------------------------------------------
def phase1_pairs(blocks: list) -> Iterator:
    """Phase 1: physically adjacent blocks (List_1, List_2, List_3), O(n)."""
    by_head = {b.head_offset: b for b in blocks}
    for a in blocks:
        b = by_head.get(a.tail_end)
        if b is not None and b is not a:
            yield a, b


def phase2_pairs(blocks: list, window: int = 4) -> Iterator:
    """Phase 2: blocks of List_1 that are neighbours in time, O(n)."""
    l1 = [b for b in blocks if b.structured and b.has_timestamp]
    l1.sort(key=lambda b: (ts_key(b.t_first), ts_key(b.t_last), b.offset))
    for i, a in enumerate(l1):
        ka = ts_key(a.t_last)
        for b in l1[i + 1:i + 1 + window]:
            if ka <= ts_key(b.t_first):
                yield a, b


def phase3_pairs(blocks: list) -> Iterator:
    """Phase 3: structured blocks (List_1 and List_2) against each other, O(n^2)."""
    s = [b for b in blocks if b.structured]
    for a in s:
        for b in s:
            if a is not b and bool(a.p_end) == bool(b.p_start):
                yield a, b


def phase4_pairs(blocks: list) -> Iterator:
    """Phase 4: every remaining block (List_1, List_2, List_3), O(n^2). Two unstructured blocks are never
    combined. REPLACE this generator (see Reassembler(phase4_pairs=...)) to optimise phase 4."""
    st = [b for b in blocks if b.structured]
    opens = [b for b in st if b.p_end]
    closed = [b for b in st if not b.p_end]
    tails = [b for b in st if b.p_start]
    bounds = [b for b in st if not b.p_start]
    us = [b for b in blocks if not b.structured]
    for a in opens:
        for b in tails:
            if a is not b:
                yield a, b
        for b in us:
            yield a, b
    for a in us:
        for b in tails:
            yield a, b
    for a in closed:
        for b in bounds:
            if a is not b:
                yield a, b


_BASELINE_PHASE3 = phase3_pairs
_BASELINE_PHASE4 = phase4_pairs


# --------------------------------------------------------------------------------------
# Fast candidate generators (fast_mode=True)
# --------------------------------------------------------------------------------------
def _attrs_key(b: DataBlock):
    """Hashable bucket key of the block attributes (None when the block has none)."""
    v = getattr(b, 'attrs', None)
    if isinstance(v, dict):
        return tuple(sorted((repr(k), repr(x)) for k, x in v.items()))
    try:
        hash(v)
        return v
    except TypeError:
        return repr(v)


def _ts_pair(b: DataBlock) -> Optional[tuple]:
    """(ts_key(t_first), ts_key(t_last)) or None when the block has no usable timestamps."""
    if getattr(b, 'has_timestamp', False) and b.t_first is not None and b.t_last is not None:
        return ts_key(b.t_first), ts_key(b.t_last)
    return None


class _AttrTimeIndex:
    """Blocks of one list bucketed by attributes. query(a) returns, in the original list order, the blocks
    b != a with the same attributes and, if both have timestamps, ts_key(a.t_last) <= ts_key(b.t_first)."""

    def __init__(self, blocks: list):
        self._buckets: dict = {}
        for pos, b in enumerate(blocks):
            bk = self._buckets.setdefault(_attrs_key(b), ([], []))     # (timed, untimed)
            tp = _ts_pair(b)
            if tp is None:
                bk[1].append((pos, b))
            else:
                bk[0].append((tp[0], pos, b))
        self._sorted: dict = {}
        for k, (timed, untimed) in self._buckets.items():
            timed.sort(key=lambda t: (t[0], t[1]))
            self._sorted[k] = [t[0] for t in timed]

    def query(self, a: DataBlock) -> list:
        k = _attrs_key(a)
        bk = self._buckets.get(k)
        if bk is None:
            return []
        timed, untimed = bk
        tp = _ts_pair(a)
        if tp is None:
            cand = [(p, b) for _, p, b in timed] + untimed
        else:
            i = bisect_left(self._sorted[k], tp[1])                  # first t_first >= a.t_last
            cand = [(p, b) for _, p, b in timed[i:]] + untimed
        cand.sort(key=lambda t: t[0])                                # same order as the baseline generator
        return [b for _, b in cand if b is not a]


def fast_phase3_pairs(blocks: list) -> Iterator:
    """Phase 3, bucketed: same pairs as phase3_pairs() restricted to equal attributes and, when both
    blocks have timestamps, ts_key(a.t_last) <= ts_key(b.t_first). Candidate order is preserved."""
    s = [b for b in blocks if b.structured]
    by_start = {True: _AttrTimeIndex([b for b in s if b.p_start]),
                False: _AttrTimeIndex([b for b in s if not b.p_start])}
    for a in s:
        for b in by_start[bool(a.p_end)].query(a):                   # bool(a.p_end) == bool(b.p_start)
            yield a, b


class _Seam:
    __slots__ = ('known', 'edge')

    def __init__(self, known: frozenset, edge: Optional[str]):
        self.known = known              # non-separator boundary tokens present in index_all
        self.edge = edge                # token touching the seam (last of a / first of b)


def _is_sep(tok: str) -> bool:
    return not any(c.isalnum() for c in tok)


def _boundary_tokens(line: bytes, head: bool) -> list:
    chunk = line[:SEAM_BYTES] if head else line[-SEAM_BYTES:]
    toks = [t.text for t in tokenize(chunk.decode('utf-8', 'replace'))]
    toks = [t for t in toks if not _is_sep(t)]
    return toks[:SEAM_TOKENS] if head else toks[-SEAM_TOKENS:]


def fast_phase4_pairs(blocks: list, index_all: Optional[ContentIndex] = None) -> Iterator:
    """Phase 4, pruned. Structured/structured pairs: equal attributes + timestamp order (as phase 3).
    Pairs involving an unstructured block (List_3) are yielded only if a.tail_end == b.head_offset or the
    boundary tokens of a and b share a non-separator token known to index_all (SEAM_JOIN_CHECK additionally
    accepts a split word: last token of a + first token of b is a known word). Without index_all the
    seam test cannot run and no unstructured pair is pruned. Candidate order is preserved."""
    st = [b for b in blocks if b.structured]
    opens = [b for b in st if b.p_end]
    closed = [b for b in st if not b.p_end]
    tails = [b for b in st if b.p_start]
    bounds = [b for b in st if not b.p_start]
    us = [b for b in blocks if not b.structured]
    tails_ix, bounds_ix = _AttrTimeIndex(tails), _AttrTimeIndex(bounds)

    tail_cache: dict = {}
    head_cache: dict = {}

    def seam_tail(b: DataBlock) -> _Seam:
        s = tail_cache.get(b.uid)
        if s is None:
            toks = _boundary_tokens(b.lines[-1], False) if b.lines else []
            s = tail_cache[b.uid] = _Seam(frozenset(t for t in toks if index_all.fw(t) > 0),
                                          toks[-1] if toks else None)
        return s

    def seam_head(b: DataBlock) -> _Seam:
        s = head_cache.get(b.uid)
        if s is None:
            toks = _boundary_tokens(b.lines[0], True) if b.lines else []
            s = head_cache[b.uid] = _Seam(frozenset(t for t in toks if index_all.fw(t) > 0),
                                          toks[0] if toks else None)
        return s

    def gate(a: DataBlock, b: DataBlock) -> bool:
        if a.tail_end == b.head_offset or index_all is None:
            return True
        ta, hb = seam_tail(a), seam_head(b)
        if ta.known & hb.known:
            return True
        return bool(SEAM_JOIN_CHECK and ta.edge and hb.edge and index_all.fw(ta.edge + hb.edge) > 0)

    for a in opens:
        for b in tails_ix.query(a):
            yield a, b
        for b in us:
            if gate(a, b):
                yield a, b
    for a in us:
        for b in tails:
            if gate(a, b):
                yield a, b
    for a in closed:
        for b in bounds_ix.query(a):
            yield a, b


# --------------------------------------------------------------------------------------
# Reassembler
# --------------------------------------------------------------------------------------
@dataclass
class PhaseStat:
    phase: int
    tau: float
    seconds: float = 0.0
    rounds: int = 0
    candidates: int = 0
    soc_computations: int = 0
    merges: int = 0
    blocks_in: int = 0
    blocks_out: int = 0


@dataclass
class ReassemblyResult:
    blocks: list
    phases: list
    seconds: float


class Reassembler:
    def __init__(self, blocks: Iterable, index_all: ContentIndex, params: Optional[IndexParams] = None,
                 taus: tuple = TAU, disc: Optional[Discriminator] = None,
                 phase4_pairs: Callable = phase4_pairs, verbose: bool = False, fast_mode: bool = True):
        self.blocks = {b.uid: b for b in blocks}
        self.disc = disc or Discriminator()
        self.fast_mode = fast_mode
        self.calc = SOCCalculator(index_all, params, fast_mode=fast_mode)
        self.taus = taus
        gen3: Callable = phase3_pairs
        if fast_mode:
            gen3 = fast_phase3_pairs
            if phase4_pairs is _BASELINE_PHASE4:          # a custom phase-4 generator passed by the caller wins
                phase4_pairs = partial(fast_phase4_pairs, index_all=index_all)
        self.generators = [phase1_pairs, phase2_pairs, gen3, phase4_pairs]
        self.verbose = verbose
        self._cache: dict = {}

    # ---- evaluation of one candidate ------------------------------------------------
    def _edge(self, a: DataBlock, b: DataBlock) -> Optional[Edge]:
        key = (a.uid, b.uid)
        if key in self._cache:
            return self._cache[key]
        jn = self.disc.check(a, b)                        # Regex / Attributes / Timestamp
        e = None
        if jn is not None:
            soc = self.calc.compute(a, b, jn)
            e = Edge(a, b, jn, soc, soc.mean())
        self._cache[key] = e
        return e

    # ---- conflicts ---------------------------------------------------------------------
    @staticmethod
    def _resolve(edges: list) -> list:
        alive = set(range(len(edges)))

        def settle(side: int) -> None:
            groups: dict = {}
            for i in sorted(alive):
                key = edges[i].a.uid if side == 0 else edges[i].b.uid     # same first / same second block
                groups.setdefault(key, []).append(i)
            for g in groups.values():
                while len(g) > 1:
                    r = vote(edges[g[0]], edges[g[1]])
                    if r == 'drop_second':
                        alive.discard(g.pop(1))
                    elif r == 'drop_first':
                        alive.discard(g.pop(0))
                    else:
                        alive.discard(g[0])
                        alive.discard(g[1])
                        g = g[2:]

        settle(0)
        settle(1)
        while True:                                       # combination cycles
            succ = {edges[i].a.uid: i for i in alive}
            cyc = None
            for start in succ:
                seen, cur = [], start
                while cur in succ and cur not in seen:
                    seen.append(cur)
                    cur = edges[succ[cur]].b.uid
                if cur in seen:
                    cyc = [succ[u] for u in seen[seen.index(cur):]]
                    break
            if cyc is None:
                break
            if len(cyc) == 2:
                r = vote(edges[cyc[0]], edges[cyc[1]])
                if r in ('drop_first', 'drop_both'):
                    alive.discard(cyc[0])
                if r in ('drop_second', 'drop_both'):
                    alive.discard(cyc[1])
            else:
                alive.discard(min(cyc, key=lambda i: edges[i].mean))
        return [edges[i] for i in sorted(alive)]

    # ---- one phase -------------------------------------------------------------------
    def _run_phase(self, no: int) -> PhaseStat:
        st = PhaseStat(no, self.taus[no - 1], blocks_in=len(self.blocks))
        t0 = time.perf_counter()
        soc0 = self.calc.computations
        gen, tau = self.generators[no - 1], self.taus[no - 1]
        while True:
            st.rounds += 1
            cands = []
            for a, b in gen(list(self.blocks.values())):
                e = self._edge(a, b)
                if e is not None and e.mean > tau:        # combinations with meanSOC <= tau are dropped
                    cands.append(e)
            st.candidates += len(cands)
            if not cands:
                break
            edges = self._resolve(cands)
            nxt = {e.a.uid: e for e in edges}
            has_in = {e.b.uid for e in edges}
            merged = 0
            for e in edges:
                if e.a.uid in has_in:
                    continue                              # not the head of a chain
                cur, used, ed = e.a, [e.a], e
                while ed is not None:
                    nb = ed.b
                    if nb.uid not in self.blocks:
                        break
                    jn = ed.jn if cur is ed.a else self.disc.check(cur, nb)
                    if jn is None:
                        break
                    cur = self.disc.build(cur, nb, jn)
                    used.append(nb)
                    merged += 1
                    ed = nxt.get(nb.uid)
                if len(used) > 1:
                    for u in used:
                        self.blocks.pop(u.uid, None)
                        self.calc.forget(u.uid)
                    self.blocks[cur.uid] = cur
            st.merges += merged
            if merged == 0:
                break
        st.seconds = time.perf_counter() - t0
        st.soc_computations = self.calc.computations - soc0
        st.blocks_out = len(self.blocks)
        if self.verbose:
            print(f"  phase {no}: tau={tau} rounds={st.rounds} merges={st.merges} "
                  f"SOC={st.soc_computations} blocks {st.blocks_in}->{st.blocks_out} ({st.seconds:.2f}s)")
        return st

    def run(self) -> ReassemblyResult:
        t0 = time.perf_counter()
        phases = [self._run_phase(i) for i in (1, 2, 3, 4)]
        blocks = sorted(self.blocks.values(),
                        key=lambda b: (b.t_first is None, ts_key(b.t_first) if b.t_first else (), b.offset))
        return ReassemblyResult(blocks, phases, time.perf_counter() - t0)
