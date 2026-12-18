#!/usr/bin/env python3
"""
scanner.py - Identify and classify data blocks (paper section 3.2).

* DataBlock      : one scanned (or later reassembled) block of json-file data.
* Discriminator  : the three constraints (Regex / Attributes / Timestamp).
                   Also provides the junction check + merge used by reassembler.py.
* scan_image()   : fixed-step scan of the image, producing List_1 / List_2 / List_3.

Terminology
-----------
p_start : bytes before the first complete log-line header, i.e. the *tail* of a line that
          started in an earlier block.
lines   : complete json-file log lines (each one ends with "\\n").
p_end   : bytes after the last complete line, i.e. the *head* of a line continued in a
          later block.
An unstructured block (pure message content) is stored with p_start = whole data.
"""
from __future__ import annotations

import itertools
import os
import re
import time
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Optional



USE_FAST_KERNEL = True

HEADER = b'{"log":"'
MAX_LINE_LEN = 1 << 17          # sanity cap for a reassembled line (JSON escaping can expand data)
MAX_CONTENT_BYTES = 16384       # docker default max message size (paper section 2)

# --------------------------------------------------------------------------------------
# Regular expressions describing the json-file line (paper Fig. 1)
# --------------------------------------------------------------------------------------
_ESC = rb'\\["\\/bfnrtu]'
STR_PAT = rb'(?:[^"\\\x00-\x1f]++|' + _ESC + rb')*+'
_KV = rb'"' + STR_PAT + rb'":"' + STR_PAT + rb'"'
ATTRS_PAT = rb'\{(?:' + _KV + rb'(?:,' + _KV + rb')*)?\}'
TS_PAT = rb'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z'

LINE_RE = re.compile(
    rb'\{"log":"(?P<log>' + STR_PAT + rb')","stream":"(?P<stream>stdout|stderr)",'
    rb'(?:"attrs":(?P<attrs>' + ATTRS_PAT + rb'),)?'
    rb'"time":"(?P<time>' + TS_PAT + rb')"\}\n'
)

# A fragment of a JSON string value (pure message content, no structure)
_FRAG_PAT = rb'[^\x00-\x1f]?(?:[^"\\\x00-\x1f]++|' + _ESC + rb')*+'
FRAG_RE = re.compile(_FRAG_PAT + rb'\\?')


def _nest(lit: bytes, tail: bytes) -> bytes:
    """Regex matching any non-empty prefix of `lit`; the full literal may be followed by `tail`."""
    out = re.escape(lit[-1:]) + tail
    for i in range(len(lit) - 2, -1, -1):
        out = re.escape(lit[i:i + 1]) + b'(?:' + out + b')?'
    return out


def _chain(parts) -> bytes:
    """Regex matching every prefix of the concatenation of `parts`."""
    def build(i: int) -> bytes:
        if i == len(parts):
            return b''
        p = parts[i]
        rest = build(i + 1)
        rest_opt = (b'(?:' + rest + b')?') if rest else b''
        if p[0] == 'lit':
            return _nest(p[1], rest_opt)
        if p[0] == 'alt':
            return b'(?:' + b'|'.join(_nest(x, rest_opt) for x in p[1]) + b')'
        return b'(?:' + p[1] + rest_opt + b'|' + p[2] + b')'      # ('re', full, partial)
    return build(0)


_common = [('lit', HEADER), ('re', STR_PAT, STR_PAT + rb'\\'), ('lit', b'","stream":"'),
           ('alt', [b'stdout",', b'stderr",'])]
_time_part = [('re', TS_PAT, rb'[0-9T:.\-]*'), ('lit', b'"}\n')]
# HEAD_RE: any prefix of a json-file log line which starts with the header (a "head" = p_end)
HEAD_RE = re.compile(
    _chain(_common + [('lit', b'"attrs":'), ('re', ATTRS_PAT, rb'\{[^\n]*'), ('lit', b',"time":"')] + _time_part)
    + b'|' + _chain(_common + [('lit', b'"time":"')] + _time_part)
)

# TAIL_RE: any suffix of a json-file log line which ends with the line footer (a "tail" = p_start)
_HDR_SUF = b'|'.join(re.escape(HEADER[k:]) for k in range(1, len(HEADER)))
_STREAM_FULL = rb'"stream":"(?:stdout|stderr)",'
_REST = rb'(?:"attrs":' + ATTRS_PAT + rb',)?"time":"' + TS_PAT + rb'"\}\n'
_STREAM_SUF = b'|'.join(re.escape(s) for s in sorted(
    {lit[k:] for lit in (b'"stream":"stdout",', b'"stream":"stderr",') for k in range(1, len(lit))},
    key=len, reverse=True))
_TIME_SUF = b'|'.join(re.escape(s) for s in sorted(
    {b'"time":"'[k:] for k in range(1, len(b'"time":"') + 1)}, key=len, reverse=True))
_A1 = (rb'(?:(?:' + _HDR_SUF + rb')?[^\x00-\x1f]?(?:[^"\\\x00-\x1f]++|' + _ESC + rb')*+",|,)?'
       + _STREAM_FULL + _REST)
_A2 = rb'(?:' + _STREAM_SUF + rb')?' + _REST
_B = rb'[^\n]*?\},"time":"' + TS_PAT + rb'"\}\n'
_C = rb'(?:' + _TIME_SUF + rb')?[0-9T:.\-]*Z?"?\}\n'
TAIL_RE = re.compile(b'(?:' + _A1 + b'|' + _A2 + b'|' + _B + b'|' + _C + b')')

_TIME_AT_END = re.compile(rb'"time":"(' + TS_PAT + rb')"\}\n\Z')
_STREAM_RE = re.compile(rb'"stream":"(?:stdout|stderr)",')
_ATTRS_OBS = re.compile(rb'"attrs":(' + ATTRS_PAT + rb'),"time":"')
_TSK = re.compile(rb'(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))?Z')


# --------------------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------------------
@lru_cache(maxsize=1 << 18)
def ts_key(ts: bytes) -> tuple:
    """Sortable key for an RFC3339Nano timestamp (docker trims trailing zeros of the fraction)."""
    m = _TSK.fullmatch(ts)
    if m is None:
        raise ValueError(f"bad timestamp {ts!r}")
    g = m.groups()
    frac = int(g[6].ljust(9, b'0')) if g[6] else 0
    return (int(g[0]), int(g[1]), int(g[2]), int(g[3]), int(g[4]), int(g[5]), frac)


def line_time(line: bytes) -> Optional[bytes]:
    m = _TIME_AT_END.search(line[-96:])
    return m.group(1) if m else None


def tail_time(tail: bytes) -> Optional[bytes]:
    m = _TIME_AT_END.search(tail[-96:])
    return m.group(1) if m else None


def first_unescaped_quote(data: bytes, start: int = 0) -> int:
    """Index of the first '"' that is not escaped by a backslash, or -1."""
    i, n = start, len(data)
    while i < n:
        c = data[i]
        if c == 0x5C:           # backslash: skip the escaped character
            i += 2
        elif c == 0x22:
            return i
        else:
            i += 1
    return -1


def _observe_attrs(part: bytes) -> Optional[tuple[Optional[bytes]]]:
    """Return (attrs,) if `part` tells us the attrs of its line (attrs may be None = no attrs)."""
    m = _ATTRS_OBS.search(part)
    if m:
        return (m.group(1),)
    m = _STREAM_RE.search(part)
    if m and part.startswith(b'"time":"', m.end()):
        return (None,)
    return None


def _utf8_ok(data: bytes) -> bool:
    try:
        data.decode('utf-8')
        return True
    except UnicodeDecodeError:
        pass
    core = data[3:-3] if len(data) > 8 else b''
    try:
        core.decode('utf-8')
        return True
    except UnicodeDecodeError:
        return False


_uid = itertools.count(1)


# --------------------------------------------------------------------------------------
# DataBlock
# --------------------------------------------------------------------------------------
@dataclass(eq=False)
class DataBlock:
    offset: int                      # offset of the first byte of the first span
    data: bytes                      # raw data
    kind: str                        # 'structured' | 'unstructured'
    lines: list                      # complete log lines (bytes, each ends with \n)
    p_start: bytes                   # tail of a line started elsewhere (unstructured: all data)
    p_end: bytes                     # head of a line continued elsewhere
    attrs: Optional[bytes]           # shared attrs value (b'{"tag":"123"}') or None
    attrs_known: bool                # False -> attrs could not be observed in this block
    t_first: Optional[bytes]         # first timestamp in the block (including the one in p_start)
    t_last: Optional[bytes]          # last timestamp in the block
    spans: list = field(default_factory=list)       # [(offset, length), ...] physical pieces in order
    uid: int = field(default_factory=lambda: next(_uid))
    # Set only by --salvage: the head/tail edge of this block was corrupt and was dropped, so the block
    # must NOT be glued to a neighbour as if that edge were a clean line boundary.
    lost_head: bool = False
    lost_tail: bool = False

    @property
    def structured(self) -> bool:
        return self.kind == 'structured'

    @property
    def head_offset(self) -> int:
        return self.spans[0][0]

    @property
    def tail_end(self) -> int:
        o, n = self.spans[-1]
        return o + n

    @property
    def has_timestamp(self) -> bool:
        return self.t_first is not None

    @property
    def first_line_time(self) -> Optional[bytes]:
        return line_time(self.lines[0]) if self.lines else None

    def __repr__(self) -> str:
        return (f"DataBlock(uid={self.uid}, off={self.offset}, {self.kind}, lines={len(self.lines)}, "
                f"p_start={len(self.p_start)}B, p_end={len(self.p_end)}B, spans={len(self.spans)})")


@dataclass
class Junction:
    """Result of validating the combination (a, b)."""
    kind: str                  # 'line' (S+S), 'head' (S+U), 'tail' (U+S), 'boundary'
    j: bytes                   # bytes of the line piece created at the junction
    cut: int                   # position of the fragmentation point inside j
    jtime: Optional[bytes]
    attrs: Optional[bytes]
    attrs_known: bool


# --------------------------------------------------------------------------------------
# Discriminator
# --------------------------------------------------------------------------------------
class Discriminator:
    """Only blocks matching all three constraints (Regex, Attributes, Timestamp) are valid."""

    def __init__(self, salvage: bool = False):
        # salvage=False -> original strict whole-block rejection (frozen baseline behaviour)
        self.salvage = salvage
        self.salvage_stats = {'blocks': 0, 'lines': 0, 'dropped_segments': 0}

    # ---- single block ----------------------------------------------------------------
    def parse(self, data: bytes, offset: int) -> Optional[DataBlock]:
        """Strict parse; with salvage=True a block rejected by the strict rule is retried line by line."""
        blk = self.parse_strict(data, offset)
        if blk is None and self.salvage:
            blk = self.parse_salvage(data, offset)
        return blk

    def parse_salvage(self, data: bytes, offset: int) -> Optional[DataBlock]:
        """Line-level salvage for a block that failed strict parsing.

        Keeps every complete, valid json-file line and drops only the broken pieces. Edges (p_start /
        p_end) are kept when they are individually valid, otherwise dropped and flagged lost_head /
        lost_tail so the reassembler never treats them as clean line boundaries. The Attributes and
        Timestamp constraints are still enforced on what is kept (a block that mixes two containers or
        has decreasing time is still rejected), so salvage only relaxes the Regex constraint.
        """
        starts = []
        pos = data.find(HEADER)
        while pos != -1:
            starts.append(pos)
            pos = data.find(HEADER, pos + 1)
        if not starts:
            return None

        lines: list = []
        obs: list = []
        times: list = []
        dropped = 0
        p_end = b''
        lost_tail = False
        n = len(starts)
        for i, s in enumerate(starts):
            last = (i + 1 == n)
            seg = data[s:] if last else data[s:starts[i + 1]]
            m = LINE_RE.match(seg)
            if m is not None:
                lines.append(seg[:m.end()])
                obs.append((m.group('attrs'),))
                times.append(m.group('time'))
                rem = seg[m.end():]
                if rem:
                    if last and len(rem) < len(HEADER) and HEADER.startswith(rem):
                        p_end = rem                     # clean partial header of the next line
                    else:
                        dropped += 1                    # junk glued after a complete line
                        if last:
                            lost_tail = True
            elif last and HEAD_RE.fullmatch(seg) is not None:
                p_end = seg                             # valid head of a line continued elsewhere
                o = _observe_attrs(seg)
                if o:
                    obs.append(o)
            else:
                dropped += 1                            # broken / seam-split line: discard it only
                if last:
                    lost_tail = True
        if not lines and not p_end:
            return None

        p_start = data[:starts[0]]
        lost_head = False
        if p_start:
            if TAIL_RE.fullmatch(p_start) is None:
                p_start, lost_head = b'', True
            else:
                o = _observe_attrs(p_start)
                if o:
                    obs.append(o)
                t = tail_time(p_start)
                if t:
                    times.insert(0, t)

        vals = {o[0] for o in obs}
        if len(vals) > 1:
            return None                                 # Attributes constraint
        keys = [ts_key(t) for t in times]
        if any(keys[i] > keys[i + 1] for i in range(len(keys) - 1)):
            return None                                 # Timestamp constraint
        attrs_known = bool(obs)
        self.salvage_stats['blocks'] += 1
        self.salvage_stats['lines'] += len(lines)
        self.salvage_stats['dropped_segments'] += dropped
        return DataBlock(
            offset=offset, data=data, kind='structured', lines=lines, p_start=p_start, p_end=p_end,
            attrs=next(iter(vals)) if attrs_known else None, attrs_known=attrs_known,
            t_first=times[0] if times else None, t_last=times[-1] if times else None,
            spans=[(offset, len(data))], lost_head=lost_head, lost_tail=lost_tail)

    def parse_strict(self, data: bytes, offset: int) -> Optional[DataBlock]:
        """Return a structured DataBlock, or None if `data` does not follow the json-file format."""
        if HEADER not in data and b'}\n' not in data:
            return None
        starts = []
        pos = data.find(HEADER)
        while pos != -1:
            starts.append(pos)
            pos = data.find(HEADER, pos + 1)

        lines: list = []
        obs: list = []
        times: list = []
        p_end = b''
        if starts:
            p_start = data[:starts[0]]
            n = len(starts)
            for i, s in enumerate(starts):
                if i + 1 < n:
                    seg = data[s:starts[i + 1]]
                    m = LINE_RE.fullmatch(seg)
                    if m is None:
                        return None                     # Regex constraint violated
                    lines.append(seg)
                    obs.append((m.group('attrs'),))
                    times.append(m.group('time'))
                else:
                    seg = data[s:]
                    m = LINE_RE.match(seg)
                    if m is not None:
                        rem = seg[m.end():]
                        if rem and not (len(rem) < len(HEADER) and HEADER.startswith(rem)):
                            return None
                        lines.append(seg[:m.end()])
                        obs.append((m.group('attrs'),))
                        times.append(m.group('time'))
                        p_end = rem
                    else:
                        if HEAD_RE.fullmatch(seg) is None:
                            return None
                        p_end = seg
                        o = _observe_attrs(seg)
                        if o:
                            obs.append(o)
        else:
            p_start = data
            for k in range(len(HEADER) - 1, 0, -1):     # partial header at the very end?
                if data.endswith(HEADER[:k]) and data[:-k].endswith(b'}\n'):
                    p_start, p_end = data[:-k], HEADER[:k]
                    break
            if not p_start:
                return None
        if p_start:
            if TAIL_RE.fullmatch(p_start) is None:
                return None
            o = _observe_attrs(p_start)
            if o:
                obs.append(o)
            t = tail_time(p_start)
            if t:
                times.insert(0, t)

        # Attributes constraint: all observed attrs identical
        vals = {o[0] for o in obs}
        if len(vals) > 1:
            return None
        # Timestamp constraint: time is non-decreasing (long messages share one timestamp)
        keys = [ts_key(t) for t in times]
        if any(keys[i] > keys[i + 1] for i in range(len(keys) - 1)):
            return None
        attrs_known = bool(obs)
        return DataBlock(
            offset=offset, data=data, kind='structured', lines=lines, p_start=p_start, p_end=p_end,
            attrs=next(iter(vals)) if attrs_known else None, attrs_known=attrs_known,
            t_first=times[0] if times else None, t_last=times[-1] if times else None,
            spans=[(offset, len(data))])

    def fragment(self, data: bytes, offset: int) -> Optional[DataBlock]:
        """Return an unstructured DataBlock if `data` looks like a pure JSON-string fragment."""
        if not data or FRAG_RE.fullmatch(data) is None or not _utf8_ok(data):
            return None
        return DataBlock(offset=offset, data=data, kind='unstructured', lines=[], p_start=data, p_end=b'',
                         attrs=None, attrs_known=False, t_first=None, t_last=None,
                         spans=[(offset, len(data))])

    # ---- combination of two blocks ---------------------------------------------------
    def check(self, a: DataBlock, b: DataBlock) -> Optional[Junction]:
        """Validate the combination (a, b) (a first, b second) without building the block."""
        if a is b or (a.kind == 'unstructured' and b.kind == 'unstructured'):
            return None
        if a.attrs_known and b.attrs_known and a.attrs != b.attrs:
            return None
        ta = a.t_last
        tb = b.first_line_time if b.lines else (None if b.p_start else b.t_first)
        if ta and tb and ts_key(ta) > ts_key(tb) and not (a.p_end or b.p_start):
            return None
        jtime = None
        if a.p_end:
            if b.kind == 'unstructured':
                j = a.p_end + b.data
                if len(j) > MAX_LINE_LEN or HEAD_RE.fullmatch(j) is None:
                    return None
                return Junction('head', j, len(a.p_end), None, a.attrs, a.attrs_known)
            if not b.p_start:
                return None
            j = a.p_end + b.p_start
            if len(j) > MAX_LINE_LEN:
                return None
            m = LINE_RE.fullmatch(j)
            if m is None:
                return None
            jtime = m.group('time')
            jobs = (m.group('attrs'),)
            kind = 'line'
        elif a.kind == 'unstructured':
            if not b.p_start:
                return None
            j = a.data + b.p_start
            if len(j) > MAX_LINE_LEN or TAIL_RE.fullmatch(j) is None:
                return None
            jobs = _observe_attrs(j)
            jtime = tail_time(j)
            kind = 'tail'
        else:
            if b.p_start or b.kind == 'unstructured':
                return None
            if a.lost_tail or b.lost_head:              # salvaged block: that edge is not a clean boundary
                return None
            return Junction('boundary', b'', 0, None,
                            a.attrs if a.attrs_known else b.attrs, a.attrs_known or b.attrs_known)
        # attrs consistency with the junction observation
        seen = [x for x in ((a.attrs,) if a.attrs_known else None, (b.attrs,) if b.attrs_known else None, jobs)
                if x is not None]
        if len({x[0] for x in seen}) > 1:
            return None
        # timestamp continuity across the junction
        if jtime:
            kj = ts_key(jtime)
            if ta and ts_key(ta) > kj:
                return None
            fl = b.first_line_time
            if fl and kj > ts_key(fl):
                return None
        cut = len(a.p_end) if kind == 'line' else len(a.data)
        return Junction(kind, j, cut, jtime, seen[0][0] if seen else None, bool(seen))

    def build(self, a: DataBlock, b: DataBlock, jn: Junction) -> DataBlock:
        """Create the combined block (call only with a Junction returned by check(a, b))."""
        if jn.kind == 'line':
            lines = a.lines + [jn.j] + b.lines
            p_start, p_end = a.p_start, b.p_end
            lost_head, lost_tail = a.lost_head, b.lost_tail
        elif jn.kind == 'head':
            lines, p_start, p_end = list(a.lines), a.p_start, jn.j
            lost_head, lost_tail = a.lost_head, False
        elif jn.kind == 'tail':
            lines, p_start, p_end = list(b.lines), jn.j, b.p_end
            lost_head, lost_tail = False, b.lost_tail
        else:
            lines, p_start, p_end = a.lines + b.lines, a.p_start, b.p_end
            lost_head, lost_tail = a.lost_head, b.lost_tail
        t_first = a.t_first or jn.jtime or b.first_line_time
        if b.lines:
            t_last = b.t_last
        else:
            t_last = jn.jtime or a.t_last
        return DataBlock(
            offset=a.offset, data=a.data + b.data, kind='structured', lines=lines, p_start=p_start, p_end=p_end,
            attrs=jn.attrs, attrs_known=jn.attrs_known, t_first=t_first, t_last=t_last,
            spans=a.spans + b.spans, lost_head=lost_head, lost_tail=lost_tail)

    def merge(self, a: DataBlock, b: DataBlock) -> Optional[DataBlock]:
        jn = self.check(a, b)
        return None if jn is None else self.build(a, b, jn)


# --------------------------------------------------------------------------------------
# Scanning
# --------------------------------------------------------------------------------------
@dataclass
class ScanResult:
    list1: list                 # structured + timestamp
    list2: list                 # structured, no timestamp
    list3: list                 # unstructured blocks adjacent to structured ones
    step_size: int
    image_size: int
    stats: dict = field(default_factory=dict)

    def all_blocks(self) -> list:
        return self.list1 + self.list2 + self.list3


def scan_image(path: str, step_size: int = 512, disc: Optional[Discriminator] = None,
               salvage: bool = False) -> ScanResult:
    if step_size not in (512, 1024, 2048, 4096):
        raise ValueError("step_size must be 512, 1024, 2048 or 4096")
    disc = disc or Discriminator(salvage=salvage)
    t0 = time.perf_counter()
    size = os.path.getsize(path)
    nblocks = (size + step_size - 1) // step_size
    structured: dict[int, DataBlock] = {}
    zero_blocks = 0

    # Pass 1: structured blocks
    with open(path, 'rb') as f:
        idx = 0
        chunk_len = step_size * 2048
        while True:
            chunk = f.read(chunk_len)
            if not chunk:
                break
            for pos in range(0, len(chunk), step_size):
                data = chunk[pos:pos + step_size]
                if data.count(0) == len(data):
                    zero_blocks += 1
                else:
                    blk = disc.parse(data, idx * step_size)
                    if blk is not None:
                        structured[idx] = blk
                idx += 1

        # Pass 2: unstructured blocks physically next to structured ones (<= 16384/step blocks)
        max_run = max(1, MAX_CONTENT_BYTES // step_size)
        selected: dict[int, DataBlock] = {}
        rejected: set[int] = set()

        def probe(i: int) -> Optional[DataBlock]:
            if i in selected:
                return selected[i]
            if i in rejected:
                return None
            f.seek(i * step_size)
            blk = disc.fragment(f.read(step_size), i * step_size)
            if blk is None:
                rejected.add(i)
            else:
                selected[i] = blk
            return blk

        for i, blk in structured.items():
            if blk.p_end:                                   # content continues after this block
                for j in range(i + 1, min(i + max_run, nblocks - 1) + 1):
                    if j in structured or probe(j) is None:
                        break
            if blk.p_start:                                 # content started before this block
                for j in range(i - 1, max(i - max_run, 0) - 1, -1):
                    if j in structured or probe(j) is None:
                        break

    s_blocks = [structured[i] for i in sorted(structured)]
    list1 = [b for b in s_blocks if b.has_timestamp]
    list2 = [b for b in s_blocks if not b.has_timestamp]
    list3 = [selected[i] for i in sorted(selected)]
    stats = {
        'image_bytes': size, 'step_size': step_size, 'total_blocks': nblocks, 'zero_blocks': zero_blocks,
        'list1': len(list1), 'list2': len(list2), 'list3': len(list3),
        'complete_lines_seen': sum(len(b.lines) for b in s_blocks),
        'salvage': disc.salvage,
        'salvaged_blocks': disc.salvage_stats['blocks'],
        'salvaged_lines': disc.salvage_stats['lines'],
        'salvage_dropped_segments': disc.salvage_stats['dropped_segments'],
        'seconds': time.perf_counter() - t0,
    }
    return ScanResult(list1, list2, list3, step_size, size, stats)
