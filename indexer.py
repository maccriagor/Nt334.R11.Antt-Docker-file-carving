#!/usr/bin/env python3
"""
indexer.py - Content statistics and fast similarity search (paper section 3.3).

* Tokenizer      : message -> sentences -> words (Fig. 10 / Fig. 11), ANSI aware.
* CountTrie      : prefix tree / suffix tree with frequency counters.
* NeighborTree   : "neighboring-words tree" (depth 3: root, first key, second key).
* edit_distance  : word-level Levenshtein distance (Eq. 4, 5), pair distance (Eq. 6, 7).
* MVPTree        : modified Vantage Point tree (m-VP tree, Fig. 12).
* ContentIndex   : all of the above for one set of log lines (global or per block).
"""
from __future__ import annotations

import heapq
import random
import re
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, NamedTuple, Optional, Sequence
from scanner import HEADER, LINE_RE, first_unescaped_quote

try:
    from fast_kernel import fast_word_distance
except ImportError:
    fast_word_distance = None

USE_FAST_KERNEL = True

# --------------------------------------------------------------------------------------
# Tokenizer
# --------------------------------------------------------------------------------------
_ESC = r'\\u001[bB]'
_PATTERNS = [
    ('ansi_sent', _ESC + r'\[\?25[hl]'),                       # \u001b[?25h / \u001b[?25l
    ('ansi_csi', _ESC + r'\[[0-?]*[ -/]*[@-~]'),               # CSI sequences, e.g. \u001b[01;34m
    ('ansi_osc', _ESC + r'\][0-9]*;?'),                        # OSC, e.g. \u001b]0;
    ('ansi_oth', _ESC + r'[@-Z\\-_]'),
    ('sent_esc', r'\\[rn"b]|\\u0007'),                          # \r \n \" \b \a
    ('word_esc', r'\\\\|\\u[0-9a-fA-F]{4}|\\[tf/]'),            # \\  \u003c \u003e ...
    ('ellipsis', r'\.\.\.|\u2026'),
    ('spaces', r' {2,}'),                                      # consecutive spaces align text
    ('ip', r'(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\w)'),
    ('marker', r'[^\W_]+@[^\W_]+'),                            # input line marker user@container_id
    ('version', r'\d+(?:\.\d+)+(?![^\W_])'),                   # 14.01, 3.8.6, decimals
    ('number', r'\d+(?:[eE][+-]?\d+)?(?![^\W_])'),             # integer / scientific
    ('word', r'[^\W_]+'),                                      # common word
    ('punct_sent', r'[;?!\[\]]'),
    ('other', r'.'),                                           # any other single char = word separator
]
_SENT_SEP = {'ansi_sent', 'sent_esc', 'ellipsis', 'spaces', 'punct_sent'}
_TOKEN_RE = re.compile('|'.join(f'(?P<{n}>{p})' for n, p in _PATTERNS), re.DOTALL)


class Token(NamedTuple):
    text: str
    start: int
    end: int
    sentence_sep: bool


class SentenceSpan(NamedTuple):
    start: int
    end: int
    words: tuple


def tokenize(text: str) -> list:
    """All separators are words too (paper 3.3.1)."""
    return [Token(m.group(), m.start(), m.end(), m.lastgroup in _SENT_SEP) for m in _TOKEN_RE.finditer(text)]


def sentence_spans(tokens: Sequence[Token]) -> list:
    """Split a token list into sentences; sentence separators delimit and are not part of any sentence."""
    out, cur, s = [], [], 0
    for t in tokens:
        if t.sentence_sep:
            if cur:
                out.append(SentenceSpan(s, cur_end, tuple(cur)))
                cur = []
        else:
            if not cur:
                s = t.start
            cur.append(t.text)
            cur_end = t.end
    if cur:
        out.append(SentenceSpan(s, cur_end, tuple(cur)))
    return out


# --------------------------------------------------------------------------------------
# Prefix / suffix trees and neighboring-words trees
# --------------------------------------------------------------------------------------
class CountTrie:
    """Trie whose nodes count how many words pass through them (prefix count) / end there."""
    __slots__ = ('root', 'reverse')

    def __init__(self, reverse: bool = False):
        self.root = [0, 0, {}]           # [words below/at this prefix, words equal to it, children]
        self.reverse = reverse

    def insert(self, word: str) -> None:
        node = self.root
        node[0] += 1
        for ch in (reversed(word) if self.reverse else word):
            nxt = node[2].get(ch)
            if nxt is None:
                nxt = node[2][ch] = [0, 0, {}]
            node = nxt
            node[0] += 1
        node[1] += 1

    def _find(self, s: str):
        node = self.root
        for ch in (reversed(s) if self.reverse else s):
            node = node[2].get(ch)
            if node is None:
                return None
        return node

    def count_with(self, s: str) -> int:
        """Number of words prefixed (or suffixed, for the suffix tree) by s."""
        n = self._find(s)
        return n[0] if n else 0

    def count_word(self, w: str) -> int:
        n = self._find(w)
        return n[1] if n else 0


class NeighborTree:
    """Neighboring-words tree: root -> key1 -> key2 (3 levels). key = whole word."""

    def __init__(self):
        self.root: dict = {}

    def insert(self, k1: str, k2: str) -> None:
        node = self.root.get(k1)
        if node is None:
            node = self.root[k1] = [0, {}]
        node[0] += 1
        node[1][k2] = node[1].get(k2, 0) + 1

    def count_key1(self, k1: str) -> int:
        node = self.root.get(k1)
        return node[0] if node else 0

    def count_pair(self, k1: str, k2: str) -> int:
        node = self.root.get(k1)
        return node[1].get(k2, 0) if node else 0


# --------------------------------------------------------------------------------------
# Word-level edit distance (content distance)
# --------------------------------------------------------------------------------------
def edit_distance(a: Sequence, b: Sequence, limit: Optional[int] = None) -> int:
    """Levenshtein distance whose comparison unit is a word (Eq. 4, 5).
    If `limit` is given and the distance exceeds it, `limit + 1` is returned early."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if limit is not None and abs(la - lb) > limit:
        return limit + 1
    if la == 0:
        return lb if limit is None or lb <= limit else limit + 1
    if lb == 0:
        return la if limit is None or la <= limit else limit + 1

    if USE_FAST_KERNEL and fast_word_distance is not None:
        ta = a if isinstance(a, tuple) else tuple(a)
        tb = b if isinstance(b, tuple) else tuple(b)
        d = fast_word_distance(ta, tb)
        return d if limit is None or d <= limit else limit + 1

    # Pure-Python fallback (banded Ukkonen DP)
    i = 0
    m = min(la, lb)
    while i < m and a[i] == b[i]:
        i += 1
    a, b = a[i:], b[i:]
    la, lb = la - i, lb - i
    while la and lb and a[la - 1] == b[lb - 1]:
        la -= 1
        lb -= 1
    a, b = a[:la], b[:lb]
    if la < lb:
        a, b, la, lb = b, a, lb, la
    if lb == 0:
        return la if limit is None or la <= limit else limit + 1
    if limit is not None and la - lb > limit:
        return limit + 1
    big = la + lb + 1
    band = la if limit is None else min(limit, la)
    prev = [y if y <= band else big for y in range(lb + 1)]
    for x in range(1, la + 1):
        ax = a[x - 1]
        lo = max(1, x - band)
        hi = min(lb, x + band)
        cur = [big] * (lb + 1)
        left = x if x <= band else big
        if lo == 1:
            cur[0] = left
        else:
            left = big
        row_min = left if lo == 1 else big
        for y in range(lo, hi + 1):
            v = prev[y - 1] if ax == b[y - 1] else 1 + (prev[y - 1] if prev[y - 1] < prev[y] else prev[y])
            w = left + 1
            if w < v:
                v = w
            cur[y] = v
            left = v
            if v < row_min:
                row_min = v
        if limit is not None and row_min > limit:
            return limit + 1
        prev = cur
    r = prev[lb]
    return r if limit is None or r <= limit else limit + 1

def pair_distance(p, q, limit: Optional[int] = None) -> int:
    """Eq. 6: D((sa,sb),(sc,sd)) = D(sa,sc) + D(sb,sd)."""
    d1 = edit_distance(p[0], q[0], limit)
    if limit is not None and d1 > limit:
        return d1
    d2 = edit_distance(p[1], q[1], None if limit is None else limit - d1)
    return d1 + d2


def seq_length(s) -> int:
    return len(s)


def pair_length(p) -> int:
    """Eq. 7: |(sa,sb)| = |sa| + |sb|."""
    return len(p[0]) + len(p[1])


# --------------------------------------------------------------------------------------
# m-VP tree (modified Vantage Point tree, Fig. 12)
# --------------------------------------------------------------------------------------
class _Node:
    __slots__ = ('vp', 'bounds', 'children', 'max_hi')

    def __init__(self, vp):
        self.vp = vp
        self.bounds: list = []
        self.children: list = []
        self.max_hi = 0


class MVPTree:
    """VP tree with the two modifications of the paper:
      1. the vantage point p_v represents every point p_i with |p_v|=|p_i| and D(p_v,p_i)/|p_v| <= td
         (those points are not stored);
      2. points at the same distance from the vantage point are ordered by ||p_v|-|p_i||.
    The first vantage point is random, the following ones are the points farthest from the parent's
    vantage point. Points are split into `groups` equally sized groups by distance."""

    def __init__(self, items: Sequence, dist: Callable, length: Callable, groups: int = 3, td: float = 0.2,
                 rng: Optional[random.Random] = None):
        self.dist, self.length = dist, length
        self.groups, self.td = max(2, groups), td
        self.rng = rng or random.Random(7)
        self.distance_computations = 0
        self.represented = 0
        self.size = 0
        self.root = self._build([(p, 0) for p in items], is_root=True)

    def _d(self, a, b, limit=None):
        self.distance_computations += 1
        return self.dist(a, b, limit)

    def _build(self, pts: list, is_root: bool = False):
        if not pts:
            return None
        if is_root:
            k = self.rng.randrange(len(pts))
        else:
            k = max(range(len(pts)), key=lambda i: pts[i][1])       # farthest from parent's vantage point
        vp = pts[k][0]
        rest = pts[:k] + pts[k + 1:]
        node = _Node(vp)
        self.size += 1
        lv = self.length(vp)
        scored = []
        for p, _ in rest:
            d = self._d(vp, p)
            lp = self.length(p)
            if lp == lv and lv > 0 and d / lv <= self.td:          # modification 1
                self.represented += 1
                continue
            scored.append((d, abs(lv - lp), p))
        scored.sort(key=lambda t: (t[0], t[1]))                    # modification 2
        if not scored:
            return node
        g = min(self.groups, len(scored))
        step = -(-len(scored) // g)
        for i in range(0, len(scored), step):
            grp = scored[i:i + step]
            node.bounds.append((grp[0][0], grp[-1][0]))
            node.children.append(self._build([(p, d) for d, _, p in grp]))
        node.max_hi = max(hi for _, hi in node.bounds)
        return node

    def knn(self, q, k: int, radius: Optional[float] = None, budget: Optional[int] = None) -> list:
        """k (approximate, because of modification 1) nearest neighbours: [(distance, item), ...]."""
        heap: list = []          # max-heap through negated distance
        counter = 0
        tau = float('inf') if radius is None else float(radius)   # search radius (speed/accuracy trade-off)

        spent = 0

        def visit(node):
            nonlocal tau, counter, spent
            if budget is not None and spent >= budget and heap:
                return
            spent += 1
            limit = None if tau == float('inf') else int(tau + node.max_hi)
            d = self._d(q, node.vp, limit)
            if d <= tau and (len(heap) < k or d < tau):
                counter += 1
                heapq.heappush(heap, (-d, counter, node.vp))
                if len(heap) > k:
                    heapq.heappop(heap)
                if len(heap) == k:
                    tau = min(tau, -heap[0][0])
            order = []
            for (lo, hi), child in zip(node.bounds, node.children):
                lb = lo - d if d < lo else (d - hi if d > hi else 0)
                order.append((lb, child))
            order.sort(key=lambda t: t[0])
            for lb, child in order:
                if child is not None and lb <= tau:
                    visit(child)

        if self.root is not None:
            visit(self.root)
        return sorted(((-nd, it) for nd, _, it in heap), key=lambda t: t[0])


class NearestIndex:
    """Nearest-neighbour search over unique objects (m-VP tree; brute force for tiny sets)."""

    def __init__(self, items: Iterable, dist: Callable, length: Callable, k: int, groups: int, td: float,
                 linear_threshold: int, rng: random.Random, ratio: Optional[float] = None,
                 budget: Optional[int] = None):
        self.items = list(items)
        self.dist, self.length, self.k, self.ratio, self.budget = dist, length, k, ratio, budget
        self.tree = MVPTree(self.items, dist, length, groups, td, rng) if len(self.items) > linear_threshold else None

    def __len__(self) -> int:
        return len(self.items)

    def query(self, q) -> list:
        radius = None if self.ratio is None else int(self.ratio * self.length(q))
        if self.tree is not None:
            return self.tree.knn(q, self.k, radius, self.budget)
        heap, c, limit = [], 0, radius
        for it in self.items:
            d = self.dist(q, it, limit)
            if (limit is None or d <= limit) and (len(heap) < self.k or d < -heap[0][0]):
                c += 1
                heapq.heappush(heap, (-d, c, it))
                if len(heap) > self.k:
                    heapq.heappop(heap)
                if len(heap) == self.k:
                    limit = -heap[0][0] if limit is None else min(limit, -heap[0][0])
        return sorted(((-nd, it) for nd, _, it in heap), key=lambda t: t[0])

    def similarity(self, q) -> Optional[float]:
        """max over the nearest neighbours n of 1 - D(q,n)/max(|q|,|n|)  (Eq. 21 / 23)."""
        if not self.items:
            return None
        lq = self.length(q)
        best = 0.0
        for d, n in self.query(q):
            m = max(lq, self.length(n))
            s = 1.0 if m == 0 else 1.0 - d / m
            if s > best:
                best = s
        return max(0.0, best)


# --------------------------------------------------------------------------------------
# Content index
# --------------------------------------------------------------------------------------
@dataclass
class IndexParams:
    max_words: int = 128                 # messages longer than this are clipped (speed)
    search_ratio: float = 0.8            # neighbours farther than ratio*|query| count as dissimilar (speed)
    max_visits: int = 120                # distance computations allowed per tree query (approximate kNN)
    k_sentence: int = 4                  # average sizes of NS_i etc. reported in the paper
    k_sentence_pair: int = 5
    k_message: int = 5
    k_message_pair: int = 6
    vp_sentence: tuple = (3, 0.20)       # (groups, td) from the paper
    vp_sentence_pair: tuple = (2, 0.17)
    vp_message: tuple = (3, 0.18)
    vp_message_pair: tuple = (3, 0.18)
    linear_threshold: int = 48           # below this size brute force is cheaper than a tree
    seed: int = 7


class ContentIndex:
    """Statistics of the contents of a set of log lines (all identified blocks, or a single block)."""

    def __init__(self, params: Optional[IndexParams] = None):
        self.p = params or IndexParams()
        self.prefix_tree = CountTrie(False)
        self.suffix_tree = CountTrie(True)
        self.nw_first = NeighborTree()       # key1 = first word, key2 = second word
        self.nw_second = NeighborTree()      # key1 = second word, key2 = first word
        self._sent: set = set()
        self._sent_pair: set = set()
        self._msg: set = set()
        self._msg_pair: set = set()
        self._nn: dict = {}
        self.n_words = 0
        self.n_messages = 0

    # ---- insertion -----------------------------------------------------------------
    def _add_words(self, words: Sequence[str]) -> None:
        for w in words:
            self.prefix_tree.insert(w)
            self.suffix_tree.insert(w)
        self.n_words += len(words)
        for i in range(len(words) - 1):
            self.nw_first.insert(words[i], words[i + 1])
            self.nw_second.insert(words[i + 1], words[i])

    def add_message_text(self, text: str) -> tuple:
        """Add a complete message (value of "log"); returns the (clipped) message word tuple."""
        toks = tokenize(text)
        words = [t.text for t in toks]
        self._add_words(words)
        sents = [s.words for s in sentence_spans(toks)]
        for s in sents:
            self._sent.add(s)
        for i in range(len(sents) - 1):
            self._sent_pair.add((sents[i], sents[i + 1]))
        msg = tuple(words[:self.p.max_words])
        if msg:
            self._msg.add(msg)
        self.n_messages += 1
        self._nn.clear()
        return msg

    def add_partial_text(self, text: str, open_left: bool, open_right: bool) -> None:
        """Add words/sentences from a partial content; items touching an open edge are discarded."""
        toks = tokenize(text)
        if open_left and toks:
            toks = toks[1:]
        if open_right and toks:
            toks = toks[:-1]
        self._add_words([t.text for t in toks])
        sents = [s.words for s in sentence_spans(toks)]
        if open_left and sents:
            sents = sents[1:]
        if open_right and sents:
            sents = sents[:-1]
        for s in sents:
            self._sent.add(s)
        for i in range(len(sents) - 1):
            self._sent_pair.add((sents[i], sents[i + 1]))
        self._nn.clear()

    def add_log_lines(self, lines: Iterable[bytes]) -> None:
        """Consecutive complete log lines of one block (neighboring messages are taken from them)."""
        prev = None
        for line in lines:
            m = LINE_RE.match(line)
            if m is None:
                prev = None
                continue
            msg = self.add_message_text(m.group('log').decode('utf-8', 'replace'))
            if prev is not None and msg and prev:
                self._msg_pair.add((prev, msg))
            prev = msg

    # ---- counters (paper Eq. 14, 15, 18, 19) ------------------------------------------
    def fw(self, w: str) -> int:
        return self.prefix_tree.count_word(w)

    def fp(self, pre: str) -> int:
        return self.prefix_tree.count_with(pre)

    def fs(self, suf: str) -> int:
        return self.suffix_tree.count_with(suf)

    def ffw(self, w: str) -> int:
        return self.nw_first.count_key1(w)

    def fsw(self, w: str) -> int:
        return self.nw_second.count_key1(w)

    def fnw(self, w1: str, w2: str) -> int:
        return self.nw_first.count_pair(w1, w2)

    @property
    def is_empty(self) -> bool:
        return self.n_words == 0

    # ---- nearest-neighbour structures ----------------------------------------------------
    def _get_nn(self, kind: str) -> NearestIndex:
     nn = self._nn.get(kind)
     if nn is not None:
        return nn
     p = self.p
     seed_offset = {'sent': 0, 'sent_pair': 1, 'msg': 2, 'msg_pair': 3}[kind]
     rng = random.Random(p.seed + seed_offset)
     if kind == 'sent':
        nn = NearestIndex(self._sent, edit_distance, seq_length, p.k_sentence,
                          p.vp_sentence[0], p.vp_sentence[1], p.linear_threshold,
                          rng, p.search_ratio, p.max_visits)
     elif kind == 'sent_pair':
        nn = NearestIndex(self._sent_pair, pair_distance, pair_length, p.k_sentence_pair,
                          p.vp_sentence_pair[0], p.vp_sentence_pair[1], p.linear_threshold,
                          rng, p.search_ratio, p.max_visits)
     elif kind == 'msg':
        nn = NearestIndex(self._msg, edit_distance, seq_length, p.k_message,
                          p.vp_message[0], p.vp_message[1], p.linear_threshold,
                          rng, p.search_ratio, p.max_visits)
     elif kind == 'msg_pair':
        nn = NearestIndex(self._msg_pair, pair_distance, pair_length, p.k_message_pair,
                          p.vp_message_pair[0], p.vp_message_pair[1], p.linear_threshold,
                          rng, p.search_ratio, p.max_visits)
     else:
        raise KeyError(f"unknown similarity kind: {kind}")
     self._nn[kind] = nn
     return nn

    def finalize(self) -> None:
      for kind in ('sent', 'sent_pair', 'msg', 'msg_pair'):
        self._get_nn(kind)

    def similarity(self, kind: str, obj) -> Optional[float]:
      """kind: 'sent' | 'sent_pair' | 'msg' | 'msg_pair'. None when the index holds no such objects."""
      return self._get_nn(kind).similarity(obj)

    def distance_computations(self) -> int:
        self.finalize()
        return sum(n.tree.distance_computations for n in self._nn.values() if n.tree is not None)

    def sizes(self) -> dict:
        return {'words': self.n_words, 'sentences': len(self._sent), 'sentence_pairs': len(self._sent_pair),
                'messages': len(self._msg), 'message_pairs': len(self._msg_pair)}


def partial_content(block) -> list:
    """Partial contents of a block as (text, open_left, open_right): the tail p_start, the head p_end, or
    the whole data of an unstructured block."""
    out = []
    if block.kind == 'unstructured':
        out.append((block.data.decode('utf-8', 'replace'), True, True))
        return out
    if block.p_start:
        e = first_unescaped_quote(block.p_start)
        if e > 0 and not block.p_start.startswith(b'"'):
            out.append((block.p_start[:e].decode('utf-8', 'replace'), True, False))
    if block.p_end.startswith(HEADER) and len(block.p_end) > len(HEADER):
        body = block.p_end[len(HEADER):]
        e = first_unescaped_quote(body)
        if e == -1:
            out.append((body.decode('utf-8', 'replace'), False, True))
    return out


def build_block_index(block, params: Optional[IndexParams] = None) -> ContentIndex:
    """Content statistics of a single block (the 'fb' / 'sb' scope of the SOC)."""
    idx = ContentIndex(params)
    idx.add_log_lines(block.lines)
    for text, ol, orr in partial_content(block):
        idx.add_partial_text(text, ol, orr)
    return idx


def build_global_index(blocks: Iterable, params: Optional[IndexParams] = None) -> tuple:
    """Content statistics of all identified blocks (the 'all' scope). Returns (index, seconds)."""
    t0 = time.perf_counter()
    idx = ContentIndex(params)
    for b in blocks:
        if b.lines:
            idx.add_log_lines(b.lines)
    idx.finalize()
    return idx, time.perf_counter() - t0
