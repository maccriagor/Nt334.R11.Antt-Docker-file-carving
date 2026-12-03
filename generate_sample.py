#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
generate_sample.py
==================
Sinh ảnh đĩa thô giả lập (raw disk image) chứa các log Docker `json-file` đã bị xóa,
phục vụ kiểm thử thuật toán file carving trong bài báo:

    Ge, Xu, Qiao, Zheng (2021). "A novel file carving algorithm for docker container
    logs recorded by json-file logging driver". Forensic Science International:
    Digital Investigation 39, 301272.

Chỉ dùng thư viện chuẩn (Python 3.8+, đã thử với 3.12), không cần quyền root.

Đầu ra (trong --outdir):
    sample_disk.img          ảnh đĩa nhị phân (sector 512 B, cluster 4 KB, KHÔNG có metadata FS)
    ground_truth.log         mọi dòng log Docker hợp lệ đã nhúng vào ảnh (mỗi dòng 1 record, kết thúc '\\n')
    ground_truth_case_c.log  các dòng log có chứa khối Case c bị cô lập (carver theo bài báo sẽ bỏ qua)
    disk_map.json            bản đồ vị trí: file, mảnh (fragment), unstructured runs (Case a/b/c), vùng nhiễu

Cách chạy:
    python3 generate_sample.py
    python3 generate_sample.py --size-mb 64 --seed 7 --fill 0.5
    python3 generate_sample.py --exclude-case-c      # bỏ dòng Case c khỏi ground_truth.log

Ghi chú thiết kế (đối chiếu bài báo):
  * Định dạng dòng (Mục 2, Hình 1c):
        {"log":"...","stream":"stdout|stderr"[,"attrs":{"tag":"IN/CN/ID"}],"time":"...Z"}\\n
    `time` luôn có đúng 9 chữ số nano giây (như ví dụ trong bài báo).
  * Thông điệp dài hơn 16384 byte bị chia thành các dòng liên tiếp (16384 byte thô mỗi dòng,
    dòng cuối <= 16384), cùng `time`, cùng stream, cùng attrs (giống Moby copier.go).
  * "Unstructured block" (Mục 3.2) = sector 512 B nằm hoàn toàn bên trong giá trị của "log"
    (không chứa trọn vẹn một mục chính nào). Phân loại theo Hình 6:
        Case a: 2 phía đều liền kề sector có cấu trúc
        Case b: chỉ 1 phía liền kề sector có cấu trúc
        Case c: cả 2 phía đều là dữ liệu rác (cô lập)
  * Mọi đoạn (extent) của file log luôn cách nhau >= 1 cluster dữ liệu rác, nên các mảnh
    không bao giờ vô tình liền kề nhau trên đĩa.
"""
from __future__ import annotations

import argparse
import bisect
import calendar
import json
import random
import sys
import time
from dataclasses import dataclass
from pathlib import Path

SECTOR = 512
CLUSTER = 4096
SPC = CLUSTER // SECTOR          # sectors per cluster
MAX_MSG = 16384                  # giới hạn thông điệp của json-file driver (moby copier.go)
HEAD = '{"log":"'

WORDS = ("update upgrade install package library kernel module config socket server client "
         "request response buffer cache index table query commit rollback timeout retry connect "
         "listen accept worker thread signal restart status health check metric trace debug "
         "notice warning session token cookie header payload schema backup restore archive "
         "volume mount network bridge gateway").split()


def ceil_div(a: int, b: int) -> int:
    return -(-a // b)


# --------------------------------------------------------------------------------------
# Escape / thời gian
# --------------------------------------------------------------------------------------
_EXTRA = str.maketrans({"<": "\\u003c", ">": "\\u003e", "&": "\\u0026",
                        "\u2028": "\\u2028", "\u2029": "\\u2029"})


def json_escape(s: str) -> str:
    """Escape kiểu Docker/Go: \\r \\n \\u001b \\u0007 ... và < > & -> \\u003c \\u003e \\u0026."""
    return json.dumps(s, ensure_ascii=False)[1:-1].translate(_EXTRA)


def fmt_ts(ns: int) -> str:
    sec, frac = divmod(ns, 1_000_000_000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(sec)) + ".%09dZ" % frac


class Clock:
    """Đồng hồ đơn điệu tăng theo nano giây cho mỗi container."""

    def __init__(self, rng: random.Random):
        base = calendar.timegm((2026, 9, 1, 0, 0, 0)) + rng.randint(0, 80 * 86400)
        self.rng = rng
        self.ns = base * 10**9 + rng.randint(0, 999_999_999)

    def tick(self) -> int:
        r = self.rng.random()
        if r < 0.70:
            gap = self.rng.randint(1_000_000, 900_000_000)
        elif r < 0.95:
            gap = self.rng.randint(1_000_000_000, 30_000_000_000)
        else:
            gap = self.rng.randint(30_000_000_000, 600_000_000_000)
        self.ns += gap
        return self.ns


# --------------------------------------------------------------------------------------
# Bộ sinh thông điệp theo từng loại container
# Mỗi hàm trả về list[(stream, message)]; message luôn là ASCII.
# --------------------------------------------------------------------------------------
APT_PKGS = ["libssl1.1", "libc6-dev", "vim-runtime", "git-man", "python3-minimal", "libpython3.8",
            "ca-certificates", "openssh-client", "curl", "libcurl4", "perl-base", "zlib1g-dev"]
UAS = ["curl/7.68.0", "python-requests/2.31.0", "kube-probe/1.28",
       "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0 Safari/537.36"]
PATHS = ["/", "/index.html", "/api/v1/users", "/api/v1/orders?page=2", "/static/app.js",
         "/favicon.ico", "/healthz", "/login", "/admin", "/search?q=docker&lang=en"]
SQLS = ["SELECT * FROM users WHERE id = 42;",
        "INSERT INTO orders (id, user_id, amount) VALUES (1001, 42, 59.90);",
        "UPDATE accounts SET balance = balance - 10 WHERE id = 7;",
        "DELETE FROM sessions WHERE expires_at < now();",
        "CREATE TABLE audit_log (id serial PRIMARY KEY, msg text);",
        "DROP TABLE IF EXISTS tmp_import;",
        "SELECT count(*) FROM orders o JOIN users u ON u.id = o.user_id WHERE o.amount > 100 AND u.country <> 'VN';"]


def gen_ubuntu(rng, st, now):
    h, cwd = st["h"], st["cwd"]
    cmd = rng.choice(["ls", "ls /etc", "cd /var", "cd /", "apt-get update", "apt-get install -y vim",
                      "vim /etc/hosts", "cat /etc/os-release", "ps aux", "df -h", "whoami"])
    out = [("stdout", "\x1b]0;root@%s: %s\x07root@%s:%s# %s\r\n" % (h, cwd, h, cwd, cmd))]
    if cmd.startswith("cd "):
        st["cwd"] = cmd[3:]
    elif cmd.startswith("ls"):
        out.append(("stdout", "\x1b[0m\x1b[01;34mbin\x1b[0m  \x1b[01;34mboot\x1b[0m  \x1b[01;34mdev\x1b[0m  "
                              "\x1b[01;34metc\x1b[0m  \x1b[01;34mhome\x1b[0m  \x1b[01;34mlib\x1b[0m  "
                              "\x1b[01;34mvar\x1b[0m\r\n"))
    elif cmd == "apt-get update":
        out.append(("stdout", "\r0% [Working]\r"))
        out.append(("stdout", "\r0%% [Connecting to archive.ubuntu.com (91.189.%d.%d)]\r"
                    % (rng.randint(88, 92), rng.randint(1, 254))))
        for i in range(1, rng.randint(4, 7)):
            out.append(("stdout", "Get:%d http://archive.ubuntu.com/ubuntu %s InRelease [%d kB]\r\n"
                        % (i, rng.choice(["focal", "focal-updates", "focal-backports", "focal-security"]),
                           rng.randint(80, 270))))
        out.append(("stdout", "Fetched %.1f MB in %ds (%s kB/s)\r\n"
                    % (rng.uniform(5, 30), rng.randint(1, 9), "{:,}".format(rng.randint(2000, 9000)))))
        out.append(("stdout", "Reading package lists... Done\r\n"))
    elif cmd == "apt-get install -y vim":
        out += [("stdout", "Reading package lists... Done\r\n"),
                ("stdout", "Building dependency tree\r\n"),
                ("stdout", "Reading state information... Done\r\n")]
        if rng.random() < 0.3:
            out.append(("stdout", "E: Unable to locate package vim\r\n"))
        else:
            for p in rng.sample(APT_PKGS, 3):
                out.append(("stdout", "Setting up %s (2:8.1.%04d-3ubuntu3) ...\r\n" % (p, rng.randint(100, 999))))
    elif cmd.startswith("vim"):
        if rng.random() < 0.4:
            out.append(("stdout", "bash: vim: command not found\r\n"))
        else:
            out.append(("stdout", "\x1b[?1049h\x1b[22;0;0t\x1b[1;24r\x1b(B\x1b[m\x1b[4l\x1b[?7h\x1b[39;49m"
                                  "\x1b[?1h\x1b=\x1b[?25l\x1b[H\x1b[2J\x1b[24;1H\"/etc/hosts\" 9L, 220C"
                                  "\x1b[1;1H"))
            out.append(("stdout", "\x1b[?25h"))
            out.append(("stdout", "\x1b[?25l\x1b[%d;%dH\x1b[?25h" % (rng.randint(1, 9), rng.randint(1, 40))))
            out.append(("stdout", "\x1b[?1049l\x1b[23;0;0t\r\x1b[?1l\x1b>"))
    elif cmd == "cat /etc/os-release":
        for l in ['NAME="Ubuntu"', 'VERSION="20.04.6 LTS (Focal Fossa)"', "ID=ubuntu", "ID_LIKE=debian",
                  'PRETTY_NAME="Ubuntu 20.04.6 LTS"']:
            out.append(("stdout", l + "\r\n"))
    elif cmd == "ps aux":
        out.append(("stdout", "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\r\n"))
        out.append(("stdout", "root           1  0.0  0.1   4116  3456 pts/0    Ss   08:15   0:00 /bin/bash\r\n"))
        out.append(("stdout", "root         %d  0.0  0.1   5900  2848 pts/0    R+   08:16   0:00 ps aux\r\n"
                    % rng.randint(20, 400)))
    elif cmd == "df -h":
        out.append(("stdout", "Filesystem      Size  Used Avail Use% Mounted on\r\n"))
        out.append(("stdout", "overlay          %dG   %dG   %dG  %d%% /\r\n"
                    % (rng.randint(20, 60), rng.randint(5, 20), rng.randint(10, 40), rng.randint(10, 60))))
    elif cmd == "whoami":
        out.append(("stdout", "root\r\n"))
    return out


def intro_nginx(rng, st, now):
    return [("stdout", s + "\n") for s in [
        "/docker-entrypoint.sh: /docker-entrypoint.d/ is not empty, will attempt to perform configuration",
        "/docker-entrypoint.sh: Looking for shell scripts in /docker-entrypoint.d/",
        "/docker-entrypoint.sh: Launching /docker-entrypoint.d/10-listen-on-ipv6-by-default.sh",
        "10-listen-on-ipv6-by-default.sh: info: Getting the checksum of /etc/nginx/conf.d/default.conf",
        "/docker-entrypoint.sh: Configuration complete; ready for start up"]]


def gen_nginx(rng, st, now):
    t = time.gmtime(now // 10**9)
    ip = "172.17.0.%d" % rng.randint(1, 20)
    r = rng.random()
    st["n"] += 1
    if r < 0.80:
        line = '%s - - [%s] "%s %s HTTP/1.1" %d %d "-" "%s" "-"\n' % (
            ip, time.strftime("%d/%b/%Y:%H:%M:%S +0000", t), rng.choice(["GET", "GET", "POST", "HEAD"]),
            rng.choice(PATHS), rng.choice([200, 200, 200, 301, 304, 404, 500]), rng.randint(0, 9000),
            rng.choice(UAS))
        return [("stdout", line)]
    if r < 0.95:
        p = rng.choice(PATHS).split("?")[0]
        return [("stderr", '%s [error] 29#29: *%d open() "/usr/share/nginx/html%s" failed (2: No such file or '
                           'directory), client: %s, server: localhost, request: "GET %s HTTP/1.1", '
                           'host: "localhost:8080"\n'
                 % (time.strftime("%Y/%m/%d %H:%M:%S", t), st["n"], p, ip, p))]
    return [("stderr", "%s [notice] 1#1: signal 17 (SIGCHLD) received from %d\n"
             % (time.strftime("%Y/%m/%d %H:%M:%S", t), rng.randint(20, 40)))]


def _pgts(now):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(now // 10**9)) + ".%03d UTC" % ((now // 10**6) % 1000)


def intro_postgres(rng, st, now):
    return [("stderr", s + "\n") for s in [
        'The files belonging to this database system will be owned by user "postgres".',
        "This user must also own the server process.",
        "The database cluster will be initialized with locale \"en_US.utf8\".",
        "creating directory /var/lib/postgresql/data ... ok",
        "syncing data to disk ... ok"]]


def gen_postgres(rng, st, now):
    ts, pid = _pgts(now), st["pid"]
    pre = "%s [%d] " % (ts, pid)
    out = [("stderr", pre + "DEBUG:  StartTransaction(1) name: unnamed; blockState: DEFAULT; "
                            "state: INPROGR, xid/subid/cid: 0/1/0\n")]
    if rng.random() < 0.12:
        out.append(("stderr", pre + 'ERROR:  syntax error at or near "SELEC" at character 1\n'))
        out.append(("stderr", pre + "STATEMENT:  SELEC * FROM users;\n"))
    else:
        out.append(("stderr", pre + "LOG:  statement: " + rng.choice(SQLS) + "\n"))
    out.append(("stderr", pre + "DEBUG:  CommitTransaction(1) name: unnamed; blockState: STARTED; "
                                "state: INPROGR, xid/subid/cid: 0/1/0\n"))
    return out


def _iso_ms(now):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now // 10**9)) + ".%03dZ" % ((now // 10**6) % 1000)


def intro_node(rng, st, now):
    return [("stdout", "Running on http://0.0.0.0:8080\n")]


def gen_node(rng, st, now):
    iso = _iso_ms(now)
    r = rng.random()
    if r < 0.72:
        return [("stdout", "[%s] GET %s %d %.3f ms\n" % (iso, rng.choice(PATHS), rng.choice([200, 200, 304, 404]),
                                                       rng.uniform(0.2, 40)))]
    if r < 0.90:
        return [("stdout", "Visit received at %s, responding with current time\n" % iso)]
    return [("stderr", "Error: connect ECONNREFUSED 10.0.0.5:5432\n"),
            ("stderr", "    at TCPConnectWrapper.afterConnect [as oncomplete] (node:net:1157:16)\n"),
            ("stderr", "(node:1) [DEP0005] DeprecationWarning: Buffer() is deprecated due to security "
                       "and usability issues.\n")]


def intro_redis(rng, st, now):
    return [("stdout", "1:C %s # oO0OoO0OoO0Oo Redis is starting oO0OoO0OoO0Oo\n" % _redis_ts(now)),
            ("stdout", "1:M %s * Ready to accept connections\n" % _redis_ts(now))]


def _redis_ts(now):
    return time.strftime("%d %b %Y %H:%M:%S", time.gmtime(now // 10**9)) + ".%03d" % ((now // 10**6) % 1000)


def gen_redis(rng, st, now):
    ts = _redis_ts(now)
    pid = rng.randint(20, 90)
    r = rng.random()
    if r < 0.5:
        return [("stdout", "1:M %s * %d changes in %d seconds. Saving...\n" % (ts, rng.randint(1, 100),
                                                                              rng.choice([60, 300, 3600]))),
                ("stdout", "1:M %s * Background saving started by pid %d\n" % (ts, pid)),
                ("stdout", "%d:C %s * DB saved on disk\n" % (pid, ts)),
                ("stdout", "1:M %s * Background saving terminated with success\n" % ts)]
    if r < 0.9:
        return [("stdout", "1:M %s * Client closed connection\n" % ts)]
    return [("stderr", "1:M %s # WARNING overcommit_memory is set to 0! Background save may fail\n" % ts)]


def long_message(rng, flavor, target, nl):
    """Thông điệp thô dài >= target byte (ASCII), kết thúc bằng newline `nl`."""
    total = 0
    if flavor == "json":
        items = []
        while total < target:
            it = json.dumps({"id": rng.randint(1, 10**6), "sku": "SKU-%06d" % rng.randint(0, 999999),
                             "name": " ".join(rng.sample(WORDS, 3)), "price": round(rng.uniform(1, 500), 2),
                             "tags": rng.sample(WORDS, 2)}, separators=(",", ":"))
            items.append(it)
            total += len(it) + 1
        return '{"items":[' + ",".join(items) + "]}" + nl
    if flavor == "sql":
        vals = []
        while total < target:
            v = "(%d,'SKU-%06d','%s')" % (rng.randint(1, 10**6), rng.randint(0, 999999), " ".join(rng.sample(WORDS, 2)))
            vals.append(v)
            total += len(v) + 1
        return "INSERT INTO products (id, sku, name) VALUES " + ",".join(vals) + ";" + nl
    parts = []
    i = 0
    while total < target:
        if flavor == "apt":
            pkg, ver = rng.choice(APT_PKGS), "1.%d.%d-%dubuntu1" % (rng.randint(0, 9), rng.randint(0, 99), rng.randint(1, 9))
            piece = rng.choice([
                "Get:%d http://archive.ubuntu.com/ubuntu focal/main amd64 %s amd64 %s [%d kB]\r\n" % (i, pkg, ver, rng.randint(10, 900)),
                "\r%d%% [%d %s %d kB/%d kB %d%%]\r" % (rng.randint(1, 99), i, pkg, rng.randint(1, 500), rng.randint(500, 900), rng.randint(1, 99)),
                "Unpacking %s (%s) ...\r\n" % (pkg, ver),
                "Selecting previously unselected package %s.\r\n" % pkg,
                "\r0% [Working]\r"])
        else:  # dump
            piece = " ".join(rng.choice(WORDS) for _ in range(rng.randint(8, 16))) + nl
        parts.append(piece)
        total += len(piece)
        i += 1
    return "".join(parts) + nl


PROFILES = {
    "ubuntu":   dict(image="ubuntu",   names=["web_app", "sandbox", "build_env"], gen=gen_ubuntu, intro=None,
                     flavors=["apt", "dump"], nl="\r\n", long_stream="stdout"),
    "nginx":    dict(image="nginx",    names=["proxy", "nginx_front"], gen=gen_nginx, intro=intro_nginx,
                     flavors=["dump", "json"], nl="\n", long_stream="stderr"),
    "postgres": dict(image="postgres", names=["db_main", "pg_primary"], gen=gen_postgres, intro=intro_postgres,
                     flavors=["sql"], nl="\n", long_stream="stderr",
                     long_prefix=lambda rng, st, now: "%s [%d] LOG:  statement: " % (_pgts(now), st["pid"])),
    "node":     dict(image="node",     names=["api_gateway", "node_web"], gen=gen_node, intro=intro_node,
                     flavors=["json"], nl="\n", long_stream="stdout"),
    "redis":    dict(image="redis",    names=["cache", "session_store"], gen=gen_redis, intro=intro_redis,
                     flavors=["dump"], nl="\n", long_stream="stdout"),
}
PROFILE_ORDER = ["ubuntu", "nginx", "postgres", "node", "redis"]


# --------------------------------------------------------------------------------------
# Dựng một file log
# --------------------------------------------------------------------------------------
@dataclass
class LogLine:
    raw: bytes
    start: int          # offset trong stream của file
    end: int
    value_start: int    # offset bắt đầu / kết thúc phần giá trị của "log"
    value_end: int
    ns: int
    stream: str
    chunk_idx: int
    chunk_total: int
    group: int          # id thông điệp (các chunk của cùng thông điệp dài chung group)


@dataclass
class LogFile:
    profile: str
    image: str
    cname: str
    id64: str
    id12: str
    tag: str | None
    lines: list
    data: bytes

    @property
    def n_clusters(self) -> int:
        return ceil_div(len(self.data), CLUSTER)


def build_log_file(rng, profile, with_attrs, n_lines, n_long, long_min=20000) -> LogFile:
    prof = PROFILES[profile]
    id64 = rng.randbytes(32).hex()
    id12 = id64[:12]
    cname = rng.choice(prof["names"])
    tag = "%s/%s/%s" % (prof["image"], cname, id12) if with_attrs else None
    st = {"h": id12, "cwd": "/", "n": 0, "pid": rng.randint(50, 90)}
    clock = Clock(rng)
    lines: list[LogLine] = []
    pos = 0
    group = 0

    def emit(stream, msg):
        nonlocal pos, group
        ns = clock.tick()
        ts = fmt_ts(ns)
        chunks = [msg[i:i + MAX_MSG] for i in range(0, len(msg), MAX_MSG)] or [""]
        for j, ch in enumerate(chunks):
            val = json_escape(ch)
            tail = '","stream":"%s"' % stream
            if tag:
                tail += ',"attrs":{"tag":"%s"}' % tag
            tail += ',"time":"%s"}\n' % ts
            raw = (HEAD + val + tail).encode("utf-8")
            vs = pos + len(HEAD)
            ve = vs + len(val.encode("utf-8"))
            lines.append(LogLine(raw, pos, pos + len(raw), vs, ve, ns, stream, j, len(chunks), group))
            pos += len(raw)
        group += 1

    if prof["intro"]:
        for stream, msg in prof["intro"](rng, st, clock.ns):
            emit(stream, msg)
    long_at = sorted(rng.sample(range(5, n_lines), min(n_long, n_lines - 5))) if n_long else []
    count = 0
    while count < n_lines:
        while long_at and count >= long_at[0]:
            long_at.pop(0)
            body = long_message(rng, rng.choice(prof["flavors"]), rng.randint(long_min, long_min + 40000), prof["nl"])
            pre = prof["long_prefix"](rng, st, clock.ns) if "long_prefix" in prof else ""
            emit(prof["long_stream"], pre + body)
            count += 1
        for stream, msg in prof["gen"](rng, st, clock.ns):
            emit(stream, msg)
            count += 1
    return LogFile(profile, prof["image"], cname, id64, id12, tag, lines, b"".join(l.raw for l in lines))


def interior_clusters(line: LogLine):
    """Offset (bội của CLUSTER) các cluster nằm trọn trong giá trị của "log" của dòng."""
    out = []
    x = ceil_div(line.value_start, CLUSTER) * CLUSTER
    while x + CLUSTER <= line.value_end:
        out.append(x)
        x += CLUSTER
    return out


def make_plan(rng, lf: LogFile, scenario: str):
    """Trả về (boundaries, guards, label) hoặc None nếu kịch bản nhắm đích không khả thi.
    boundaries = chỉ số cluster (logic) nơi file bị cắt; guards = số cluster rác tối thiểu quanh mỗi mảnh."""
    m = lf.n_clusters
    if scenario in ("contiguous", "contiguous_long") or m < 2:
        return [], [1], None
    if scenario == "bi_case_b":
        cands = []
        for l in lf.lines:
            I = interior_clusters(l)
            for j in range(len(I) - 1):
                cands.append(I[j + 1] // CLUSTER)
        if not cands:
            return None
        return [rng.choice(cands)], [1, 1], "case_b"
    if scenario == "tri_case_c":
        cands = []
        for l in lf.lines:
            I = interior_clusters(l)
            for w in (1, 2):
                for j in range(len(I) - w - 1):
                    cands.append((I[j + 1] // CLUSTER, I[j + w + 1] // CLUSTER))
        if not cands:
            return None
        b1, b2 = rng.choice(cands)
        return [b1, b2], [1, 2, 1], "case_c"       # mảnh giữa cần 2 cluster rác mỗi phía
    k = 2 if scenario == "bi" or m < 3 else 3
    b = sorted(rng.sample(range(1, m), k - 1))
    return b, [1] * k, None


# --------------------------------------------------------------------------------------
# Cấp phát cluster
# --------------------------------------------------------------------------------------
class Allocator:
    def __init__(self, rng, n):
        self.rng, self.n = rng, n
        self.used = bytearray(n)

    def _fits(self, s, k, g):
        return self.used.find(1, s - g, s + k + g) == -1

    def find(self, k, g):
        hi = self.n - k - g
        if hi < g:
            return None
        for _ in range(300):
            s = self.rng.randint(g, hi)
            if self._fits(s, k, g):
                return s
        span = hi - g + 1
        start = self.rng.randint(0, span - 1)
        for off in range(span):
            s = g + (start + off) % span
            if self._fits(s, k, g):
                return s
        return None

    def allocate(self, sizes, guards, need_shuffle):
        for _ in range(40):
            starts, ok = [], True
            for k, g in zip(sizes, guards):
                s = self.find(k, g)
                if s is None:
                    ok = False
                    break
                self.used[s:s + k] = b"\x01" * k
                starts.append(s)
            if ok and (not need_shuffle or starts != sorted(starts)):
                return starts
            for s, k in zip(starts, sizes):
                self.used[s:s + k] = bytes(k)
        return None


# --------------------------------------------------------------------------------------
# Dữ liệu nhiễu (dirty data)
# --------------------------------------------------------------------------------------
def doc_package_json(rng):
    return json.dumps({"name": rng.choice(["my-app", "web-server", "api-gateway", "dashboard"]),
                       "version": "%d.%d.%d" % (rng.randint(0, 3), rng.randint(0, 20), rng.randint(0, 30)),
                       "private": True, "scripts": {"start": "node server.js", "test": "jest"},
                       "dependencies": {"express": "^4.18.2", "pg": "^8.11.3", "redis": "^4.6.10"},
                       "license": "MIT"}, indent=2)


def doc_tsconfig(rng):
    return json.dumps({"compilerOptions": {"target": "es2020", "module": "commonjs", "strict": True,
                                           "outDir": "./dist", "esModuleInterop": True},
                       "include": ["src/**/*"]}, indent=2)


def doc_daemon_json(rng):
    return json.dumps({"log-driver": "json-file", "log-opts": {"max-size": "10m", "max-file": "3"},
                       "storage-driver": "overlay2"}, indent=2)


def doc_container_config(rng):
    cid = rng.randbytes(32).hex()
    return json.dumps({"ID": cid, "Name": "/" + rng.choice(["web_app", "db_main", "cache"]),
                       "State": {"Running": False, "ExitCode": 0},
                       "LogPath": "/var/lib/docker/containers/%s/%s-json.log" % (cid, cid)})


def doc_manifest(rng):
    return json.dumps({"name": "Demo App", "short_name": "Demo", "start_url": "/", "display": "standalone",
                       "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"}]}, indent=2)


def doc_eslintrc(rng):
    return json.dumps({"extends": "eslint:recommended", "env": {"node": True, "es2021": True},
                       "rules": {"no-unused-vars": "warn", "semi": ["error", "always"]}}, indent=2)


DECOY_DOCS = [doc_package_json, doc_tsconfig, doc_daemon_json, doc_container_config, doc_manifest, doc_eslintrc]


def dirty_json_config(rng, size):
    out = bytearray()
    while len(out) < size:
        out += rng.choice(DECOY_DOCS)(rng).encode() + b"\n"
        if rng.random() < 0.4:
            break
    return bytes(out[:size]).ljust(size, b"\x00")


def dirty_ndjson_app(rng, size):
    out, n = [], 0
    while n < size:
        t = 1760000000 + rng.randint(0, 9_000_000)
        if rng.random() < 0.5:
            l = '{"level":"info","ts":%d.%03d,"caller":"server/main.go:%d","msg":"request completed","status":%d}\n' % (
                t, rng.randint(0, 999), rng.randint(10, 300), rng.choice([200, 201, 404, 500]))
        else:
            l = '{"level":30,"time":%d%03d,"pid":1,"hostname":"api","msg":"%s"}\n' % (
                t, rng.randint(0, 999), " ".join(rng.sample(WORDS, 4)))
        out.append(l)
        n += len(l)
    return "".join(out).encode()[:size]


def dirty_lookalike(rng, size):
    """JSON giống json-file nhưng sai cấu trúc (thiếu trường, sai thứ tự, stream không hợp lệ)."""
    out, n = [], 0
    while n < size:
        ts = fmt_ts((1760000000 + rng.randint(0, 9_000_000)) * 10**9 + rng.randint(0, 999_999_999))
        msg = " ".join(rng.sample(WORDS, 4)) + "\\n"
        v = rng.randint(0, 3)
        if v == 0:
            l = '{"time":"%s","stream":"stdout","log":"%s"}\n' % (ts, msg)
        elif v == 1:
            l = '{"log":"%s","stream":"stdout"}\n' % msg
        elif v == 2:
            l = '{"log":"%s","time":"%s"}\n' % (msg, ts)
        else:
            l = '{"log":"%s","stream":"stdin","time":"%s"}\n' % (msg, ts)
        out.append(l)
        n += len(l)
    return "".join(out).encode()[:size]


def dirty_text(rng, size):
    out, n = [], 0
    while n < size:
        l = "Nov %2d %02d:%02d:%02d host sshd[%d]: Accepted publickey for root from 10.0.0.%d port %d ssh2\n" % (
            rng.randint(1, 28), rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59),
            rng.randint(100, 9999), rng.randint(2, 250), rng.randint(30000, 60000))
        out.append(l)
        n += len(l)
    return "".join(out).encode()[:size]


DIRTY_KINDS = ["zero", "random", "ff", "text", "json_config", "ndjson_app", "json_lookalike"]
DIRTY_WEIGHTS = [22, 22, 3, 13, 17, 13, 10]


def make_dirty(rng, kind, size):
    if kind == "zero":
        return bytes(size)
    if kind == "random":
        return rng.randbytes(size)
    if kind == "ff":
        return b"\xff" * size
    return {"text": dirty_text, "json_config": dirty_json_config, "ndjson_app": dirty_ndjson_app,
            "json_lookalike": dirty_lookalike}[kind](rng, size)


def fill_dirty(rng, f, alloc: Allocator):
    regions = []
    used, n, c = alloc.used, alloc.n, 0
    while c < n:
        if used[c]:
            c += 1
            continue
        e = used.find(1, c)
        e = n if e == -1 else e
        while c < e:
            L = min(e - c, rng.choice([1, 1, 2, 2, 3, 4, 8]))
            kind = rng.choices(DIRTY_KINDS, DIRTY_WEIGHTS)[0]
            data = make_dirty(rng, kind, L * CLUSTER)
            if kind != "zero":
                f.seek(c * CLUSTER)
                f.write(data)
            regions.append({"kind": kind, "offset": c * CLUSTER, "size": L * CLUSTER})
            c += L
    return regions


# --------------------------------------------------------------------------------------
# Phân loại unstructured block (Hình 6) theo sector
# --------------------------------------------------------------------------------------
def locate(lines, starts, off):
    i = bisect.bisect_right(starts, off) - 1
    l = lines[i]
    if off == l.start:
        return i, "line_boundary"
    if off < l.value_start:
        return i, "header"
    if off < l.value_end:
        return i, "content"
    return i, "tail"


def classify_file(fid, lf, lc2dc, sector_class):
    def phys(ls):
        b = ls * SECTOR
        return lc2dc[b // CLUSTER] * SPC + (b % CLUSTER) // SECTOR

    for ls in range(ceil_div(len(lf.data), SECTOR)):
        sector_class[phys(ls)] = 1
    interior = {}
    for idx, l in enumerate(lf.lines):
        for ls in range(ceil_div(l.value_start, SECTOR), l.value_end // SECTOR):
            p = phys(ls)
            sector_class[p] = 2
            interior[p] = idx
    names = {0: "dirty", 1: "structured", 2: "unstructured"}
    keys = sorted(interior)
    runs, i = [], 0
    while i < len(keys):
        j = i
        while j + 1 < len(keys) and keys[j + 1] == keys[j] + 1 and interior[keys[j + 1]] == interior[keys[i]]:
            j += 1
        before = sector_class[keys[i] - 1] if keys[i] > 0 else 0
        after = sector_class[keys[j] + 1] if keys[j] + 1 < len(sector_class) else 0
        n_struct = (before == 1) + (after == 1)
        runs.append({"case": {2: "a", 1: "b", 0: "c"}[n_struct], "file_id": fid,
                     "line_index": interior[keys[i]],
                     "disk_offset": keys[i] * SECTOR, "size": (j - i + 1) * SECTOR,
                     "sector_start": keys[i], "sector_count": j - i + 1,
                     "neighbor_before": names[before], "neighbor_after": names[after]})
        i = j + 1
    return runs


# --------------------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Sinh ảnh đĩa giả lập chứa log Docker json-file đã bị xóa.")
    ap.add_argument("--size-mb", type=int, default=20, help="dung lượng ảnh đĩa (MB), mặc định 20, tối thiểu 4")
    ap.add_argument("--outdir", default=".", help="thư mục xuất (mặc định: thư mục hiện tại)")
    ap.add_argument("--seed", type=int, default=1337, help="seed ngẫu nhiên (tái lập kết quả)")
    ap.add_argument("--fill", type=float, default=0.45, help="tỷ lệ dung lượng dành cho log (0.05-0.65)")
    ap.add_argument("--exclude-case-c", action="store_true",
                    help="loại các dòng chứa khối Case c khỏi ground_truth.log")
    args = ap.parse_args()
    if args.size_mb < 4:
        ap.error("--size-mb phải >= 4")
    if not 0.05 <= args.fill <= 0.65:
        ap.error("--fill phải nằm trong [0.05, 0.65]")

    rng = random.Random(args.seed)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    size = args.size_mb * 1024 * 1024
    n_clusters = size // CLUSTER
    alloc = Allocator(rng, n_clusters)
    sector_class = bytearray(n_clusters * SPC)
    target = int(args.fill * n_clusters)

    files_meta, all_runs = [], []
    n_lines_total = n_case_c_lines = gt_written = 0
    plan_seq = ["contiguous_long", "bi_case_b", "tri_case_c"]
    used_clusters = fails = i = 0

    img_path = outdir / "sample_disk.img"
    with open(img_path, "w+b") as f, \
            open(outdir / "ground_truth.log", "wb") as gt, \
            open(outdir / "ground_truth_case_c.log", "wb") as gtc:
        f.truncate(size)

        while used_clusters < target and fails < 5:
            scenario = plan_seq[i] if i < len(plan_seq) else rng.choices(
                ["contiguous", "bi", "tri"], [0.3, 0.4, 0.3])[0]
            targeted = scenario in plan_seq
            profile = PROFILE_ORDER[i % 5] if i < 10 else rng.choice(PROFILE_ORDER)
            with_attrs = (i % 2 == 0) if i < 10 else rng.random() < 0.5
            i += 1

            plan = lf = None
            for _ in range(8 if targeted else 1):
                n_long = rng.randint(2, 3) if targeted else rng.choices([0, 1, 2], [0.5, 0.35, 0.15])[0]
                lf = build_log_file(rng, profile, with_attrs, rng.randint(150, 700), n_long)
                plan = make_plan(rng, lf, scenario)
                if plan:
                    break
            if not plan:
                plan = make_plan(rng, lf, "bi" if targeted else scenario)
            boundaries, guards, label = plan

            m = lf.n_clusters
            bounds = [0] + boundaries + [m]
            sizes = [bounds[k + 1] - bounds[k] for k in range(len(bounds) - 1)]
            shuffle = len(sizes) > 1 and (label is not None or rng.random() < 0.85)
            starts = alloc.allocate(sizes, guards, shuffle)
            if starts is None and len(sizes) > 1:       # đĩa quá chật: hạ xuống 1 đoạn liền
                boundaries, label, sizes, bounds = [], None, [m], [0, m]
                starts = alloc.allocate(sizes, [1], False)
            if starts is None:
                fails += 1
                continue
            fails = 0
            used_clusters += sum(sizes)
            fid = len(files_meta)

            # --- ghi dữ liệu vào ảnh & dựng bản đồ logic -> vật lý
            lc2dc = [0] * m
            frags = []
            for fi, (c0, c1, s) in enumerate(zip(bounds, bounds[1:], starts)):
                so = c0 * CLUSTER
                dl = min(c1 * CLUSTER, len(lf.data)) - so
                f.seek(s * CLUSTER)
                f.write(lf.data[so:so + dl])
                for lc in range(c0, c1):
                    lc2dc[lc] = s + (lc - c0)
                frags.append({"logical_index": fi, "stream_offset": so, "data_bytes": dl,
                              "disk_offset": s * CLUSTER, "disk_end": (s + c1 - c0) * CLUSTER,
                              "clusters": c1 - c0, "slack_bytes": (c1 - c0) * CLUSTER - dl,
                              "min_gap_clusters": guards[fi]})
            order = sorted(range(len(frags)), key=lambda k: frags[k]["disk_offset"])
            for rank, k in enumerate(order):
                frags[k]["physical_order"] = rank

            lstarts = [l.start for l in lf.lines]
            for fr in frags:
                a = fr["stream_offset"]
                b = a + fr["data_bytes"] - 1
                fl = bisect.bisect_right(lstarts, a) - 1
                ll = bisect.bisect_right(lstarts, b) - 1
                fr.update(first_line_index=fl, last_line_index=ll,
                          starts_mid_line=a != lf.lines[fl].start,
                          ends_mid_line=(b + 1) != lf.lines[ll].end)
            bnd = []
            for k, bc in enumerate(boundaries):
                li, loc = locate(lf.lines, lstarts, bc * CLUSTER)
                bnd.append({"between_fragments": [k, k + 1], "stream_offset": bc * CLUSTER,
                            "line_index": li, "cut_location": loc})

            runs = classify_file(fid, lf, lc2dc, sector_class)
            all_runs += runs
            case_c_idx = sorted({r["line_index"] for r in runs if r["case"] == "c"})
            cset = set(case_c_idx)

            # --- ground truth
            first_gt = gt_written + 1
            for idx, l in enumerate(lf.lines):
                if idx in cset:
                    gtc.write(l.raw)
                    if args.exclude_case_c:
                        continue
                gt.write(l.raw)
                gt_written += 1
            n_lines_total += len(lf.lines)
            n_case_c_lines += len(cset)

            groups = {}
            for idx, l in enumerate(lf.lines):
                if l.chunk_total > 1:
                    groups.setdefault(l.group, []).append(idx)
            nfr = len(frags)
            files_meta.append({
                "file_id": fid,
                "filename": "%s-json.log" % lf.id64,
                "original_path_hint": "/var/lib/docker/containers/%s/%s-json.log" % (lf.id64, lf.id64),
                "container": {"image": lf.image, "name": lf.cname, "id12": lf.id12, "id64": lf.id64},
                "has_attrs": lf.tag is not None, "tag": lf.tag,
                "size_bytes": len(lf.data), "line_count": len(lf.lines),
                "first_time": fmt_ts(lf.lines[0].ns), "last_time": fmt_ts(lf.lines[-1].ns),
                "state": "deleted_no_metadata",
                "fragmentation": "contiguous" if nfr == 1 else ("bi-fragmented" if nfr == 2 else "tri-fragmented"),
                "targeted_case": label,
                "physical_order_shuffled": [fr["physical_order"] for fr in frags] != list(range(nfr)),
                "fragments": frags, "boundaries": bnd,
                "long_messages": [{"line_indexes": v, "chunk_count": len(v), "time": fmt_ts(lf.lines[v[0]].ns)}
                                  for v in groups.values()],
                "case_c_line_indexes": case_c_idx,
                "ground_truth_first_line": first_gt,
            })
            lf.data = b""      # giải phóng bộ nhớ

        dirty = fill_dirty(rng, f, alloc)

    all_runs.sort(key=lambda r: r["disk_offset"])
    cnt = {c: sum(1 for r in all_runs if r["case"] == c) for c in "abc"}
    sec = {c: sum(r["sector_count"] for r in all_runs if r["case"] == c) for c in "abc"}
    frag_cnt = {}
    for fm in files_meta:
        frag_cnt[fm["fragmentation"]] = frag_cnt.get(fm["fragmentation"], 0) + 1
    disk_map = {
        "image": {"path": img_path.name, "size_bytes": size, "sector_size": SECTOR, "cluster_size": CLUSTER,
                  "total_sectors": n_clusters * SPC, "total_clusters": n_clusters, "seed": args.seed,
                  "filesystem_metadata": "none (không có superblock/inode/bảng phân bổ nào được ghi)",
                  "log_clusters": used_clusters, "log_fill_ratio": round(used_clusters / n_clusters, 4)},
        "summary": {"files": len(files_meta), "fragmentation": frag_cnt, "log_lines": n_lines_total,
                    "ground_truth_lines_written": gt_written,
                    "case_c_lines": n_case_c_lines, "case_c_excluded_from_ground_truth": args.exclude_case_c,
                    "unstructured_runs": cnt, "unstructured_sectors": sec},
        "files": files_meta,
        "unstructured_runs": all_runs,
        "dirty_regions": dirty,
    }
    with open(outdir / "disk_map.json", "w", encoding="utf-8") as fh:
        json.dump(disk_map, fh, indent=2)

    print("Đã tạo: %s (%d MB)" % (img_path, args.size_mb))
    print("  file log: %d  %s" % (len(files_meta), frag_cnt))
    print("  dòng log: %d (ground_truth.log: %d dòng)" % (n_lines_total, gt_written))
    print("  unstructured runs: a=%d b=%d c=%d | dòng bị ảnh hưởng bởi Case c: %d"
          % (cnt["a"], cnt["b"], cnt["c"], n_case_c_lines))
    print("  vùng nhiễu: %d | log chiếm %.1f%% đĩa" % (len(dirty), 100.0 * used_clusters / n_clusters))
    return 0


if __name__ == "__main__":
    sys.exit(main())
