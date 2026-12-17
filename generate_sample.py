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
    python3 generate_sample.py                              # = --case all (5 bộ dữ liệu, mỗi bộ 1 thư mục con)
    python3 generate_sample.py --case 1_standard            # chỉ 1 bộ, ghi thẳng vào --outdir
    python3 generate_sample.py --case 3_overwritten --outdir out --seed 7
    python3 generate_sample.py --case 1_standard --size-mb 64 --fill 0.5
    python3 generate_sample.py --exclude-case-c             # bỏ dòng Case c khỏi ground_truth.log

Các test case (--case; seed của case thứ idx = --seed + idx, idx tính từ 0 theo thứ tự dưới đây):
    1_standard         20 MB, fill 0.45  hành vi gốc: 1-3 mảnh/file, căn cluster 4096 B
    2_heavy_frag       32 MB, fill 0.50  8-20 mảnh nhỏ (đa số 1-2 cluster), xáo trộn, cách nhau >= 1 cluster rác
                                         => Phase 1 (kề nhau vật lý) gần như vô dụng, Phase 2-3 phải gộp
    3_overwritten      32 MB, fill 0.50  4-10 mảnh/file, 20-30% mảnh bị ghi đè (random/zero/ndjson_app/json_lookalike);
                                         dòng chạm mảnh bị ghi đè bị loại khỏi ground_truth.log,
                                         mảnh được đánh dấu "overwritten": true trong disk_map.json
    4_multi_tenant     40 MB, fill 0.55  12-16 container đồng thời (profile trùng lặp), Clock đồng bộ (cùng cửa sổ
                                         thời gian), trộn có/không attrs, mỗi file 4-8 mảnh
    5_adversarial_long 40 MB, fill 0.55  thông điệp dài 40000-65000 B (3-4 dòng 16384 B) bị cắt giữa thân,
                                         50% mảnh đặt lệch theo sector 512 B (--step-size 4096 sẽ bỏ sót, 512 thì thấy),
                                         ~40% vùng nhiễu là ndjson_app / json_lookalike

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

    def __init__(self, rng: random.Random, start_ns: int | None = None, scale: float = 1.0):
        """start_ns: ép thời điểm bắt đầu (case 4: các container đồng bộ). scale: co/giãn mọi khoảng cách
        thời gian (không đổi số lần gọi rng, nên nội dung log không đổi)."""
        self.rng = rng
        self.scale = scale
        if start_ns is None:
            base = calendar.timegm((2026, 9, 1, 0, 0, 0)) + rng.randint(0, 80 * 86400)
            self.ns = base * 10**9 + rng.randint(0, 999_999_999)
        else:
            self.ns = start_ns

    def tick(self) -> int:
        r = self.rng.random()
        if r < 0.70:
            gap = self.rng.randint(1_000_000, 900_000_000)
        elif r < 0.95:
            gap = self.rng.randint(1_000_000_000, 30_000_000_000)
        else:
            gap = self.rng.randint(30_000_000_000, 600_000_000_000)
        if self.scale != 1.0:
            gap = max(1, int(gap * self.scale))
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


def bounded_long_message(rng, flavor, lo, hi, nl):
    """Thông điệp thô có độ dài nằm trong [lo, hi] byte (ASCII), kết thúc bằng `nl`."""
    body = long_message(rng, flavor, rng.randint(lo, max(lo, hi - 600)), nl)
    if len(body) > hi:
        body = body[:hi - len(nl)] + nl
    return body


def build_log_file(rng, profile, with_attrs, n_lines, n_long, long_min=20000, *,
                   start_ns=None, time_scale=1.0, target_bytes=None, long_range=None) -> LogFile:
    """Mặc định hành vi gốc. Tham số mới (chỉ keyword):
      start_ns / time_scale : đồng hồ đồng bộ / co giãn thời gian (case 4)
      target_bytes          : sinh đến khi file đạt ~target_bytes thay vì n_lines dòng (thông điệp dài
                              được rải theo vị trí byte và luôn đủ n_long cái)
      long_range=(lo, hi)   : ép độ dài thông điệp dài (kể cả prefix) vào [lo, hi] byte (case 5)"""
    prof = PROFILES[profile]
    id64 = rng.randbytes(32).hex()
    id12 = id64[:12]
    cname = rng.choice(prof["names"])
    tag = "%s/%s/%s" % (prof["image"], cname, id12) if with_attrs else None
    st = {"h": id12, "cwd": "/", "n": 0, "pid": rng.randint(50, 90)}
    clock = Clock(rng, start_ns, time_scale)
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
    by_bytes = target_bytes is not None
    if by_bytes:
        long_at = sorted(rng.randint(int(target_bytes * 0.05), int(target_bytes * 0.95))
                         for _ in range(n_long)) if n_long else []
    else:
        long_at = sorted(rng.sample(range(5, n_lines), min(n_long, n_lines - 5))) if n_long else []

    def emit_long():
        if long_range:
            pre = prof["long_prefix"](rng, st, clock.ns) if "long_prefix" in prof else ""
            body = bounded_long_message(rng, rng.choice(prof["flavors"]), long_range[0] - len(pre),
                                        long_range[1] - len(pre), prof["nl"])
        else:
            body = long_message(rng, rng.choice(prof["flavors"]), rng.randint(long_min, long_min + 40000), prof["nl"])
            pre = prof["long_prefix"](rng, st, clock.ns) if "long_prefix" in prof else ""
        emit(prof["long_stream"], pre + body)

    count = 0
    while (pos < target_bytes) if by_bytes else (count < n_lines):
        while long_at and (pos if by_bytes else count) >= long_at[0]:
            long_at.pop(0)
            emit_long()
            count += 1
        for stream, msg in prof["gen"](rng, st, clock.ns):
            emit(stream, msg)
            count += 1
    while by_bytes and long_at:          # chế độ theo byte: đảm bảo đủ số thông điệp dài
        long_at.pop(0)
        emit_long()
    return LogFile(profile, prof["image"], cname, id64, id12, tag, lines, b"".join(l.raw for l in lines))


def interior_clusters(line: LogLine):
    """Offset (bội của CLUSTER) các cluster nằm trọn trong giá trị của "log" của dòng."""
    out = []
    x = ceil_div(line.value_start, CLUSTER) * CLUSTER
    while x + CLUSTER <= line.value_end:
        out.append(x)
        x += CLUSTER
    return out


def compose_sizes(rng, m, k, max_size=None):
    """k số nguyên dương có tổng m (chia ngẫu nhiên); max_size chặn kích thước mảnh (best effort)."""
    sizes = [1] * k
    open_idx = list(range(k))
    for _ in range(m - k):
        j = rng.choice(open_idx)
        sizes[j] += 1
        if max_size and sizes[j] >= max_size and len(open_idx) > 1:
            open_idx.remove(j)
    return sizes


def sizes_to_boundaries(sizes):
    out, acc = [], 0
    for s in sizes[:-1]:
        acc += s
        out.append(acc)
    return out


def plan_adversarial_long(rng, lf: LogFile):
    """Case 5: cắt DÀY ĐẶC bên trong thân các dòng thuộc thông điệp dài nhiều chunk.
    Mỗi dòng chunk: 30% không cắt (-> List_3 Case a), 30% 1 điểm cắt (-> Case b ở hai nửa),
    40% cô lập 1-2 cluster nằm gọn trong thân (-> Case c). Mảnh cô lập được guard 2 cluster mỗi phía."""
    cuts, iso = set(), set()
    for l in lf.lines:
        if l.chunk_total < 2 or len(cuts) >= 28:
            continue
        # điểm cắt (chỉ số cluster) nằm NGHIÊM NGẶT bên trong giá trị "log"
        bs = list(range(l.value_start // CLUSTER + 1, (l.value_end - 1) // CLUSTER + 1))
        if not bs:
            continue
        r = rng.random()
        if r < 0.30:
            continue
        if r >= 0.60:
            bset, taken = set(bs), set()
            for _ in range(rng.choice([1, 1, 2])):
                w = rng.choice([1, 2])
                opts = [b for b in bs if b + w in bset and not (set(range(b - 1, b + w + 2)) & taken)]
                if opts:
                    b = rng.choice(opts)
                    cuts.update((b, b + w))
                    iso.add(b)
                    taken.update(range(b, b + w + 1))
            if taken:
                continue
        cuts.add(rng.choice(bs))
    if len(cuts) < 2:
        return None
    b = sorted(cuts)
    guards = [1] + [2 if x in iso else 1 for x in b]
    return b, guards, "long_cuts"


def make_plan(rng, lf: LogFile, scenario: str):
    """Trả về (boundaries, guards, label) hoặc None nếu kịch bản nhắm đích không khả thi.
    boundaries = chỉ số cluster (logic) nơi file bị cắt; guards = số cluster rác tối thiểu quanh mỗi mảnh.
    Kịch bản mới (ngoài contiguous/bi/tri/bi_case_b/tri_case_c):
      heavy_frag       8-20 mảnh, đa số 1-2 cluster (cần file 8-40 cluster)
      overwrite_frag   4-10 mảnh (case 3)
      multi_tenant     4-8 mảnh (case 4)
      adversarial_long cắt trong thân thông điệp dài (case 5)"""
    m = lf.n_clusters
    if scenario == "heavy_frag":
        lo, hi = max(8, ceil_div(m, 2)), min(20, m)
        if lo > hi:
            return None
        k = rng.randint(lo, hi)
        return sizes_to_boundaries(compose_sizes(rng, m, k, max_size=4)), [1] * k, None
    if scenario in ("overwrite_frag", "multi_tenant"):
        klo, khi = (4, 10) if scenario == "overwrite_frag" else (4, 8)
        if m < klo:
            return None
        k = rng.randint(klo, min(khi, m))
        return sizes_to_boundaries(compose_sizes(rng, m, k)), [1] * k, None
    if scenario == "adversarial_long":
        return plan_adversarial_long(rng, lf)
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

    @staticmethod
    def asc_ratio(starts):
        """Tỉ lệ cặp mảnh liên tiếp (theo thứ tự logic) mà mảnh sau nằm SAU mảnh trước trên đĩa."""
        if len(starts) < 2:
            return 0.0
        return sum(1 for a, b in zip(starts, starts[1:]) if b > a) / (len(starts) - 1)

    def allocate(self, sizes, guards, need_shuffle, max_asc=None):
        for _ in range(40):
            starts, ok = [], True
            for k, g in zip(sizes, guards):
                s = self.find(k, g)
                if s is None:
                    ok = False
                    break
                self.used[s:s + k] = b"\x01" * k
                starts.append(s)
            if ok and (not need_shuffle or starts != sorted(starts)) and \
                    (max_asc is None or self.asc_ratio(starts) <= max_asc):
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


def dirty_lookalike(rng, size, hard=False):
    """JSON giống json-file nhưng sai cấu trúc (thiếu trường, sai thứ tự, stream không hợp lệ).
    hard=True (case 5) thêm các biến thể "suýt đúng": time chỉ 6 chữ số phân giây, attrs đặt sau time,
    thêm trường lạ giữa stream và time. Mọi biến thể đều VI PHẠM định dạng json-file (không bao giờ hợp lệ)."""
    out, n = [], 0
    while n < size:
        ts = fmt_ts((1760000000 + rng.randint(0, 9_000_000)) * 10**9 + rng.randint(0, 999_999_999))
        msg = " ".join(rng.sample(WORDS, 4)) + "\\n"
        v = rng.randint(0, 6 if hard else 3)
        if v == 0:
            l = '{"time":"%s","stream":"stdout","log":"%s"}\n' % (ts, msg)
        elif v == 1:
            l = '{"log":"%s","stream":"stdout"}\n' % msg
        elif v == 2:
            l = '{"log":"%s","time":"%s"}\n' % (msg, ts)
        elif v == 4:
            l = '{"log":"%s","stream":"stdout","time":"%s"}\n' % (msg, ts[:-4] + "Z")      # 6 chữ số phân giây
        elif v == 5:
            l = '{"log":"%s","stream":"stderr","time":"%s","attrs":{"tag":"nginx/proxy/%s"}}\n' % (
                msg, ts, rng.randbytes(6).hex())                                           # attrs sau time
        elif v == 6:
            l = '{"log":"%s","stream":"stdout","level":"info","time":"%s"}\n' % (msg, ts)  # trường lạ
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
# Case 5: ndjson_app + json_lookalike = 40% tổng trọng số (mặc định chỉ 23%)
DIRTY_WEIGHTS_ADVERSARIAL = [12, 13, 2, 8, 25, 18, 22]


def make_dirty(rng, kind, size, hard=False, tail_guard=False):
    data = _make_dirty(rng, kind, size, hard)
    if tail_guard and kind in ("ndjson_app", "json_lookalike"):
        # Dòng nhiễu bị cắt cụt ở cuối vùng có thể "dán" với phần đầu mảnh log liền sau (cắt giữa thân dòng) thành
        # một bản ghi json-file hợp lệ nằm ngoài ground truth. Xóa phần dòng dở dang để tránh dương tính giả vô tình.
        p = data.rfind(b"\n")
        if p < len(data) - 1:
            data = data[:p + 1] + bytes(len(data) - p - 1)
    return data


def _make_dirty(rng, kind, size, hard=False):
    if kind == "zero":
        return bytes(size)
    if kind == "random":
        return rng.randbytes(size)
    if kind == "ff":
        return b"\xff" * size
    if kind == "json_lookalike":
        return dirty_lookalike(rng, size, hard)
    return {"text": dirty_text, "json_config": dirty_json_config, "ndjson_app": dirty_ndjson_app}[kind](rng, size)


def fill_dirty(rng, f, alloc: Allocator, weights=None, hard=False, tail_guard=False):
    weights = weights or DIRTY_WEIGHTS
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
            kind = rng.choices(DIRTY_KINDS, weights)[0]
            data = make_dirty(rng, kind, L * CLUSTER, hard, tail_guard)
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


def classify_file(fid, lf, lc2dc, sector_class, lost_clusters=None, sec_map=None):
    """lost_clusters: tập chỉ số cluster LOGIC đã bị ghi đè (case 3) -> các sector đó là dữ liệu rác (lớp 0),
    không tính là structured/unstructured. sec_map: bảng sector logic -> sector vật lý (case 5, mảnh đặt lệch
    theo sector 512 B); nếu None thì suy ra từ lc2dc như cũ (căn cluster)."""
    lost = lost_clusters or ()

    def phys(ls):
        if sec_map is not None:
            return sec_map[ls]
        b = ls * SECTOR
        return lc2dc[b // CLUSTER] * SPC + (b % CLUSTER) // SECTOR

    for ls in range(ceil_div(len(lf.data), SECTOR)):
        if lost and ls // SPC in lost:
            continue
        sector_class[phys(ls)] = 1
    interior = {}
    for idx, l in enumerate(lf.lines):
        for ls in range(ceil_div(l.value_start, SECTOR), l.value_end // SECTOR):
            if lost and ls // SPC in lost:
                continue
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
# Các test case
# --------------------------------------------------------------------------------------
PLAN_SEQ = ["contiguous_long", "bi_case_b", "tri_case_c"]


def pick_profile(rng, i):
    profile = PROFILE_ORDER[i % 5] if i < 10 else rng.choice(PROFILE_ORDER)
    with_attrs = (i % 2 == 0) if i < 10 else rng.random() < 0.5
    return profile, with_attrs


def file_standard(rng, i, ctx):
    """Case 1: hành vi gốc (thứ tự gọi rng giữ nguyên để cùng seed cho cùng ảnh đĩa như bản cũ)."""
    scenario = PLAN_SEQ[i] if i < len(PLAN_SEQ) else rng.choices(["contiguous", "bi", "tri"], [0.3, 0.4, 0.3])[0]
    targeted = scenario in PLAN_SEQ
    profile, with_attrs = pick_profile(rng, i)
    plan = lf = None
    for _ in range(8 if targeted else 1):
        n_long = rng.randint(2, 3) if targeted else rng.choices([0, 1, 2], [0.5, 0.35, 0.15])[0]
        lf = build_log_file(rng, profile, with_attrs, rng.randint(150, 700), n_long)
        plan = make_plan(rng, lf, scenario)
        if plan:
            break
    if not plan:
        plan = make_plan(rng, lf, "bi" if targeted else scenario)
    return lf, plan


def file_heavy(rng, i, ctx):
    """Case 2: file 8-40 cluster để chia thành 8-20 mảnh nhỏ."""
    profile, with_attrs = pick_profile(rng, i)
    lf = plan = None
    for _ in range(20):
        m_cap = rng.randint(8, 40)
        n_long = 1 if (m_cap >= 24 and rng.random() < 0.4) else 0
        lf = build_log_file(rng, profile, with_attrs, 0, n_long, target_bytes=m_cap * CLUSTER - 1)
        plan = make_plan(rng, lf, "heavy_frag")
        if plan:
            break
    return lf, plan


def file_overwritten(rng, i, ctx):
    """Case 3: file cỡ như case 1, chia 4-10 mảnh (việc ghi đè thực hiện ở bước ghi ảnh)."""
    profile, with_attrs = pick_profile(rng, i)
    lf = plan = None
    for _ in range(10):
        n_long = rng.choices([0, 1, 2], [0.4, 0.4, 0.2])[0]
        lf = build_log_file(rng, profile, with_attrs, rng.randint(150, 700), n_long)
        plan = make_plan(rng, lf, "overwrite_frag")
        if plan:
            break
    return lf, plan


def setup_multi_tenant(rng, n_clusters, target):
    """Case 4: 12-16 container đồng thời; profile trùng lặp (nginx/postgres/node/ubuntu), nửa có attrs nửa không;
    mọi container bắt đầu cách nhau <= 3 s và có CÙNG độ dài cửa sổ thời gian (4-9 giờ)."""
    n = rng.randint(12, 16)
    combo = [(["nginx", "postgres", "node", "ubuntu"][j % 4], (j // 4) % 2 == 0) for j in range(n)]
    rng.shuffle(combo)
    w = [rng.uniform(0.7, 1.3) for _ in range(n)]
    tot = target * CLUSTER
    return {"n_files": n, "combo": combo, "bytes": [int(tot * x / sum(w)) for x in w],
            "t0": (calendar.timegm((2026, 9, 1, 0, 0, 0)) + rng.randint(0, 80 * 86400)) * 10**9,
            "window_ns": rng.randint(4, 9) * 3600 * 10**9}


def file_multi_tenant(rng, i, ctx):
    profile, with_attrs = ctx["combo"][i]
    tgt = ctx["bytes"][i]
    n_long = rng.randint(2, 6)
    start = ctx["t0"] + rng.randint(0, 3_000_000_000)
    # Lượt 1 đo cửa sổ thời gian tự nhiên; lượt 2 (cùng trạng thái rng => cùng nội dung) co giãn khoảng cách
    # thời gian để mọi container phủ đúng cùng một cửa sổ.
    state = rng.getstate()
    pilot = build_log_file(rng, profile, with_attrs, 0, n_long, start_ns=start, target_bytes=tgt)
    span = max(1, pilot.lines[-1].ns - pilot.lines[0].ns)
    rng.setstate(state)
    lf = build_log_file(rng, profile, with_attrs, 0, n_long, start_ns=start, target_bytes=tgt,
                        time_scale=ctx["window_ns"] / span)
    return lf, make_plan(rng, lf, "multi_tenant")


def file_adversarial(rng, i, ctx):
    profile, with_attrs = pick_profile(rng, i)
    lf = plan = None
    for _ in range(10):
        lf = build_log_file(rng, profile, with_attrs, rng.randint(150, 400), rng.randint(5, 10),
                            long_range=(40_000, 65_000))
        plan = make_plan(rng, lf, "adversarial_long")
        if plan:
            break
    return lf, plan


@dataclass
class CaseSpec:
    name: str
    size_mb: int
    fill: float
    desc: str
    factory: object
    scenario: str = "standard"           # kịch bản dùng khi chia lại (replan)
    setup: object = None                 # setup(rng, n_clusters, target) -> ctx
    fixed_files: bool = False            # True: số file do setup quyết định (case 4)
    dirty_weights: tuple = tuple(DIRTY_WEIGHTS)
    hard_dirty: bool = False
    p_misalign: float = 0.0              # xác suất mảnh đặt lệch theo sector 512 B
    overwrite: bool = False
    force_shuffle: bool = False
    max_asc: float | None = None
    replan: int = 1                      # số lần thử chia + cấp phát lại khi đĩa chật
    degrade: bool = False                # hạ xuống 1 đoạn liền nếu không cấp phát được (chỉ case 1)
    max_fails: int = 5                   # số file liên tiếp không cấp phát được thì dừng (đĩa đã quá chật)
    tail_guard: bool = False             # chặn dòng nhiễu cụt "dán" với mảnh log kề bên (case 2-5; case 1 giữ nguyên)


CASES = {c.name: c for c in [
    CaseSpec("1_standard", 20, 0.45, "1-3 mảnh/file, căn cluster 4096 B", file_standard, degrade=True),
    CaseSpec("2_heavy_frag", 32, 0.50, "8-20 mảnh nhỏ/file, xáo trộn, cách nhau >= 1 cluster rác", file_heavy,
             scenario="heavy_frag", force_shuffle=True, max_asc=0.5, replan=4, tail_guard=True),
    CaseSpec("3_overwritten", 32, 0.50, "4-10 mảnh/file, 20-30% mảnh bị ghi đè", file_overwritten,
             scenario="overwrite_frag", overwrite=True, force_shuffle=True, replan=4, tail_guard=True),
    CaseSpec("4_multi_tenant", 40, 0.55, "12-16 container đồng thời, cùng cửa sổ thời gian, 4-8 mảnh/file",
             file_multi_tenant, scenario="multi_tenant", setup=setup_multi_tenant, fixed_files=True,
             force_shuffle=True, replan=8, tail_guard=True),
    CaseSpec("5_adversarial_long", 40, 0.55, "thông điệp dài bị cắt giữa thân, 50% mảnh lệch sector 512 B",
             file_adversarial, scenario="adversarial_long", dirty_weights=tuple(DIRTY_WEIGHTS_ADVERSARIAL),
             hard_dirty=True, p_misalign=0.5, force_shuffle=True, replan=4, tail_guard=True, max_fails=10),
]}
CASE_NAMES = list(CASES)
OVERWRITE_KINDS = ["random", "zero", "ndjson_app", "json_lookalike"]


def pick_overwrite(rng, nfr):
    """Chọn ngẫu nhiên các mảnh (đầu / giữa / cuối đều có thể) chiếm 20-30% số mảnh của file."""
    cands = [n for n in range(1, nfr) if 0.2 - 1e-9 <= n / nfr <= 0.3 + 1e-9]
    if not cands:
        best = min(abs(n / nfr - 0.25) for n in range(1, nfr))
        cands = [n for n in range(1, nfr) if abs(n / nfr - 0.25) <= best + 1e-9]
    n_over = rng.choice(cands)
    return {fi: rng.choice(OVERWRITE_KINDS) for fi in rng.sample(range(nfr), n_over)}


# --------------------------------------------------------------------------------------
# Sinh một bộ dữ liệu
# --------------------------------------------------------------------------------------
def generate_case(spec: CaseSpec, seed, outdir: Path, size_mb, fill, exclude_case_c, verbose=True):
    rng = random.Random(seed)
    outdir.mkdir(parents=True, exist_ok=True)
    size = size_mb * 1024 * 1024
    n_clusters = size // CLUSTER
    alloc = Allocator(rng, n_clusters)
    sector_class = bytearray(n_clusters * SPC)
    target = int(fill * n_clusters)
    ctx = spec.setup(rng, n_clusters, target) if spec.setup else {}

    files_meta, all_runs, extra_regions = [], [], []
    n_lines_total = n_case_c_lines = n_lost_lines = gt_written = 0
    used_clusters = fails = i = 0

    img_path = outdir / "sample_disk.img"
    with open(img_path, "w+b") as f, \
            open(outdir / "ground_truth.log", "wb") as gt, \
            open(outdir / "ground_truth_case_c.log", "wb") as gtc:
        f.truncate(size)

        while fails < spec.max_fails and ((i < ctx["n_files"]) if spec.fixed_files else (used_clusters < target)):
            idx = i
            i += 1
            lf, plan = spec.factory(rng, idx, ctx)
            if plan is None:
                fails += 1
                continue

            starts = None
            for attempt in range(spec.replan):
                boundaries, guards, label = plan
                m = lf.n_clusters
                bounds = [0] + boundaries + [m]
                sizes = [bounds[k + 1] - bounds[k] for k in range(len(bounds) - 1)]
                if spec.force_shuffle:
                    shuffle = len(sizes) > 1
                else:
                    shuffle = len(sizes) > 1 and (label is not None or rng.random() < 0.85)
                # mảnh đặt lệch sector: dịch điểm bắt đầu 1..7 sector trong cluster đầu (chiếm thêm 1 cluster)
                shifts = [rng.randint(1, SPC - 1) if rng.random() < spec.p_misalign else 0 for _ in sizes] \
                    if spec.p_misalign > 0 else [0] * len(sizes)
                foot = [s + (1 if sh else 0) for s, sh in zip(sizes, shifts)]
                starts = alloc.allocate(foot, guards, shuffle, max_asc=spec.max_asc)
                if starts is None and len(sizes) > 1 and spec.degrade:    # đĩa quá chật: hạ xuống 1 đoạn liền
                    boundaries, label, sizes, bounds, shifts = [], None, [m], [0, m], [0]
                    starts = alloc.allocate(sizes, [1], False)
                if starts is not None:
                    break
                if attempt + 1 < spec.replan:
                    plan = make_plan(rng, lf, spec.scenario) or plan
            if starts is None:
                fails += 1
                continue
            fails = 0
            used_clusters += sum(sizes)
            fid = len(files_meta)
            nfr = len(sizes)

            # --- ghi đè (case 3): chọn mảnh nào bị thay bằng dữ liệu rác
            over = pick_overwrite(rng, nfr) if (spec.overwrite and nfr > 1) else {}

            # --- ghi dữ liệu vào ảnh & dựng bản đồ logic -> vật lý
            lc2dc = [0] * m
            sec_map = [0] * (m * SPC)
            lost_clusters = set()
            frags = []
            for fi, (c0, c1, s) in enumerate(zip(bounds, bounds[1:], starts)):
                sh = shifts[fi]
                k = c1 - c0
                base = s * CLUSTER + sh * SECTOR
                so = c0 * CLUSTER
                dl = min(c1 * CLUSTER, len(lf.data)) - so
                if sh:      # phần đệm đầu/cuối của cluster lệch: điền rác (decoy) thay vì để trống
                    for off, ln in ((s * CLUSTER, sh * SECTOR), (base + k * CLUSTER, CLUSTER - sh * SECTOR)):
                        pk = rng.choices(DIRTY_KINDS, spec.dirty_weights)[0]
                        if pk != "zero":
                            f.seek(off)
                            f.write(make_dirty(rng, pk, ln, spec.hard_dirty, spec.tail_guard))
                        extra_regions.append({"kind": pk, "offset": off, "size": ln, "edge_pad": True,
                                              "file_id": fid})
                if fi in over:
                    ok_ = over[fi]
                    if ok_ != "zero":
                        f.seek(base)
                        f.write(make_dirty(rng, ok_, k * CLUSTER, spec.hard_dirty, spec.tail_guard))
                    extra_regions.append({"kind": ok_, "offset": base, "size": k * CLUSTER,
                                          "overwritten_fragment": {"file_id": fid, "logical_index": fi}})
                    lost_clusters.update(range(c0, c1))
                else:
                    f.seek(base)
                    f.write(lf.data[so:so + dl])
                for lc in range(c0, c1):
                    lc2dc[lc] = s + (lc - c0)
                for ls in range(c0 * SPC, c1 * SPC):
                    sec_map[ls] = base // SECTOR + (ls - c0 * SPC)
                fr = {"logical_index": fi, "stream_offset": so, "data_bytes": dl,
                      "disk_offset": base, "disk_end": base + k * CLUSTER,
                      "clusters": k, "slack_bytes": k * CLUSTER - dl,
                      "min_gap_clusters": guards[fi],
                      "overwritten": fi in over,
                      "cluster_aligned": base % CLUSTER == 0, "sector_shift": sh,
                      "position": "only" if nfr == 1 else ("head" if fi == 0 else ("tail" if fi == nfr - 1 else "interior"))}
                if fi in over:
                    fr["overwrite_kind"] = over[fi]
                frags.append(fr)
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

            # --- dòng bị ghi đè: bất kỳ dòng nào có byte nằm trong cluster bị ghi đè
            lost_lines = set()
            if lost_clusters:
                for li, l in enumerate(lf.lines):
                    if any(c in lost_clusters for c in range(l.start // CLUSTER, (l.end - 1) // CLUSTER + 1)):
                        lost_lines.add(li)

            runs = classify_file(fid, lf, lc2dc, sector_class, lost_clusters or None, sec_map)
            for r in runs:
                r["line_lost"] = r["line_index"] in lost_lines   # run còn trên đĩa nhưng dòng đã mất (mồ côi)
            all_runs += runs
            case_c_idx = sorted({r["line_index"] for r in runs if r["case"] == "c" and not r["line_lost"]})
            cset = set(case_c_idx)

            # --- ground truth
            first_gt = gt_written + 1
            for li, l in enumerate(lf.lines):
                if li in lost_lines:
                    continue
                if li in cset:
                    gtc.write(l.raw)
                    if exclude_case_c:
                        continue
                gt.write(l.raw)
                gt_written += 1
            n_lines_total += len(lf.lines)
            n_lost_lines += len(lost_lines)
            n_case_c_lines += len(cset)

            groups = {}
            for li, l in enumerate(lf.lines):
                if l.chunk_total > 1:
                    groups.setdefault(l.group, []).append(li)
            files_meta.append({
                "file_id": fid,
                "filename": "%s-json.log" % lf.id64,
                "original_path_hint": "/var/lib/docker/containers/%s/%s-json.log" % (lf.id64, lf.id64),
                "container": {"image": lf.image, "name": lf.cname, "id12": lf.id12, "id64": lf.id64},
                "has_attrs": lf.tag is not None, "tag": lf.tag,
                "size_bytes": len(lf.data), "line_count": len(lf.lines),
                "first_time": fmt_ts(lf.lines[0].ns), "last_time": fmt_ts(lf.lines[-1].ns),
                "state": "deleted_no_metadata",
                "fragmentation": "contiguous" if nfr == 1 else ("bi-fragmented" if nfr == 2 else
                                                                ("tri-fragmented" if nfr == 3 else "multi-fragmented")),
                "fragment_count": nfr,
                "targeted_case": label,
                "physical_order_shuffled": [fr["physical_order"] for fr in frags] != list(range(nfr)),
                "fragments": frags, "boundaries": bnd,
                "long_messages": [{"line_indexes": v, "chunk_count": len(v), "time": fmt_ts(lf.lines[v[0]].ns)}
                                  for v in groups.values()],
                "case_c_line_indexes": case_c_idx,
                "overwritten_fragments": sorted(over),
                "lost_line_indexes": sorted(lost_lines),
                "ground_truth_first_line": first_gt,
            })
            lf.data = b""      # giải phóng bộ nhớ

        dirty = fill_dirty(rng, f, alloc, spec.dirty_weights, spec.hard_dirty, spec.tail_guard)
    dirty = sorted(dirty + extra_regions, key=lambda r: r["offset"])

    all_runs.sort(key=lambda r: r["disk_offset"])
    cnt = {c: sum(1 for r in all_runs if r["case"] == c) for c in "abc"}
    sec = {c: sum(r["sector_count"] for r in all_runs if r["case"] == c) for c in "abc"}
    frag_cnt = {}
    for fm in files_meta:
        frag_cnt[fm["fragmentation"]] = frag_cnt.get(fm["fragmentation"], 0) + 1
    all_frags = [fr for fm in files_meta for fr in fm["fragments"]]
    n_frag = len(all_frags)
    n_over = sum(1 for fr in all_frags if fr["overwritten"])
    n_mis = sum(1 for fr in all_frags if not fr["cluster_aligned"])
    chunk_hist = {}
    for fm in files_meta:
        for lm in fm["long_messages"]:
            chunk_hist[lm["chunk_count"]] = chunk_hist.get(lm["chunk_count"], 0) + 1
    summary = {"case": spec.name, "files": len(files_meta), "fragmentation": frag_cnt,
               "fragments_total": n_frag,
               "fragments_per_file": {"min": min((fm["fragment_count"] for fm in files_meta), default=0),
                                      "max": max((fm["fragment_count"] for fm in files_meta), default=0),
                                      "avg": round(n_frag / max(1, len(files_meta)), 2)},
               "log_lines": n_lines_total, "ground_truth_lines_written": gt_written,
               "case_c_lines": n_case_c_lines, "case_c_excluded_from_ground_truth": exclude_case_c,
               "unstructured_runs": cnt, "unstructured_sectors": sec,
               "orphaned_runs": sum(1 for r in all_runs if r["line_lost"]),
               "overwritten_fragments": n_over,
               "overwritten_fraction": round(n_over / max(1, n_frag), 4),
               "lost_lines": n_lost_lines,
               "misaligned_fragments": n_mis,
               "misaligned_fraction": round(n_mis / max(1, n_frag), 4),
               "long_message_chunk_histogram": {str(k): v for k, v in sorted(chunk_hist.items())}}
    if spec.fixed_files and files_meta:
        lo, hi = max(fm["first_time"] for fm in files_meta), min(fm["last_time"] for fm in files_meta)
        wmin, wmax = min(fm["first_time"] for fm in files_meta), max(fm["last_time"] for fm in files_meta)
        summary["time_window"] = {"all_containers_share": lo < hi, "common_start": lo, "common_end": hi,
                                  "union_start": wmin, "union_end": wmax,
                                  "containers_with_attrs": sum(1 for fm in files_meta if fm["has_attrs"]),
                                  "containers_without_attrs": sum(1 for fm in files_meta if not fm["has_attrs"])}
    disk_map = {
        "image": {"path": img_path.name, "size_bytes": size, "sector_size": SECTOR, "cluster_size": CLUSTER,
                  "total_sectors": n_clusters * SPC, "total_clusters": n_clusters, "seed": seed,
                  "case": spec.name, "case_description": spec.desc,
                  "filesystem_metadata": "none (không có superblock/inode/bảng phân bổ nào được ghi)",
                  "log_clusters": used_clusters, "log_fill_ratio": round(used_clusters / n_clusters, 4)},
        "summary": summary,
        "files": files_meta,
        "unstructured_runs": all_runs,
        "dirty_regions": dirty,
    }
    with open(outdir / "disk_map.json", "w", encoding="utf-8") as fh:
        json.dump(disk_map, fh, indent=2)

    if verbose:
        print("Đã tạo: %s (%d MB) [%s]" % (img_path, size_mb, spec.name))
        print("  file log: %d  %s" % (len(files_meta), frag_cnt))
        print("  dòng log: %d (ground_truth.log: %d dòng, mất do ghi đè: %d)" % (n_lines_total, gt_written, n_lost_lines))
        print("  unstructured runs: a=%d b=%d c=%d | dòng bị ảnh hưởng bởi Case c: %d"
              % (cnt["a"], cnt["b"], cnt["c"], n_case_c_lines))
        print("  mảnh: %d (ghi đè %d, lệch sector %d) | vùng nhiễu: %d | log chiếm %.1f%% đĩa"
              % (n_frag, n_over, n_mis, len(dirty), 100.0 * used_clusters / n_clusters))
    return {"case": spec.name, "dir": str(outdir), "size_mb": size_mb, "files": len(files_meta),
            "frags": n_frag, "fpf": summary["fragments_per_file"]["avg"],
            "fill": 100.0 * used_clusters / n_clusters, "lines": n_lines_total, "gt": gt_written,
            "a": cnt["a"], "b": cnt["b"], "c": cnt["c"], "over": n_over, "mis": n_mis}


def print_summary_table(results):
    cols = [("case", "case", 20, "<"), ("size_mb", "MB", 4, ">"), ("files", "files", 6, ">"),
            ("frags", "frags", 6, ">"), ("fpf", "fr/file", 8, ">"), ("fill", "fill%", 6, ">"),
            ("lines", "lines", 8, ">"), ("gt", "GT lines", 9, ">"), ("a", "a", 5, ">"), ("b", "b", 5, ">"),
            ("c", "c", 5, ">"), ("over", "ovw", 5, ">"), ("mis", "sect512", 8, ">")]
    line = "  ".join(format(h, "%s%d" % (al, w)) for _, h, w, al in cols)
    print("\n" + line)
    print("-" * len(line))
    for r in results:
        cells = []
        for k, _, w, al in cols:
            v = r[k]
            if k == "fill":
                v = "%.1f" % v
            elif k == "fpf":
                v = "%.1f" % v
            cells.append(format(str(v), "%s%d" % (al, w)))
        print("  ".join(cells))
    print("\n(a/b/c = số unstructured run theo Hình 6; ovw = mảnh bị ghi đè; sect512 = mảnh đặt lệch sector 512 B)")
    for r in results:
        print("  %-20s -> %s" % (r["case"], r["dir"]))


# --------------------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Sinh ảnh đĩa giả lập chứa log Docker json-file đã bị xóa.")
    ap.add_argument("--case", choices=CASE_NAMES + ["all"], default="all",
                    help="test case cần sinh (mặc định: all = cả 5, mỗi case một thư mục con của --outdir)")
    ap.add_argument("--size-mb", type=int, default=None,
                    help="dung lượng ảnh đĩa (MB), tối thiểu 4; mặc định theo từng case (20/32/32/40/40)")
    ap.add_argument("--outdir", default=".", help="thư mục xuất (mặc định: thư mục hiện tại)")
    ap.add_argument("--seed", type=int, default=1337,
                    help="seed gốc; case thứ idx (0..4) dùng seed + idx nên cùng kết quả dù chạy riêng hay --case all")
    ap.add_argument("--fill", type=float, default=None,
                    help="tỷ lệ dung lượng dành cho log (0.05-0.65); mặc định theo từng case (0.45/0.50/0.50/0.55/0.55)")
    ap.add_argument("--exclude-case-c", action="store_true",
                    help="loại các dòng chứa khối Case c khỏi ground_truth.log")
    args = ap.parse_args()
    if args.size_mb is not None and args.size_mb < 4:
        ap.error("--size-mb phải >= 4")
    if args.fill is not None and not 0.05 <= args.fill <= 0.65:
        ap.error("--fill phải nằm trong [0.05, 0.65]")

    outdir = Path(args.outdir)
    names = CASE_NAMES if args.case == "all" else [args.case]
    results = []
    for name in names:
        idx = CASE_NAMES.index(name)
        spec = CASES[name]
        sub = outdir / name if args.case == "all" else outdir
        if args.case == "all":
            print("[%d/%d] %s ..." % (len(results) + 1, len(names), name), flush=True)
        results.append(generate_case(spec, args.seed + idx, sub,
                                     args.size_mb if args.size_mb is not None else spec.size_mb,
                                     args.fill if args.fill is not None else spec.fill,
                                     args.exclude_case_c, verbose=args.case != "all"))
    if args.case == "all":
        print_summary_table(results)
    return 0


if __name__ == "__main__":
    sys.exit(main())
