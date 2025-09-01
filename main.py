#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import signal
import sys
import time
import json
import itertools
from dataclasses import dataclass
from datetime import datetime
from collections import Counter
from typing import List, Dict, Any, Tuple, Optional
from multiprocessing import Pool, cpu_count

# -------------------- CONFIG --------------------

@dataclass
class DetectorConfig:
    # Brute force
    login_keywords: Tuple[str, ...] = ("login", "signin", "wp-login.php", "xmlrpc.php")
    brute_force_threshold: int = 5          # total hits to login-like paths per IP

    # Scanning / URL fuzzing via clustered 4xx
    scan_4xx_threshold: int = 5             # total 4xx per IP (assets excluded)

    # DoS spike (per-second)
    dos_per_second_threshold: int = 20      # requests in same second per IP

    # Suspicious methods
    allowed_methods: Tuple[str, ...] = ("GET", "POST", "HEAD")
    flag_methods: Tuple[str, ...] = ("PUT", "DELETE", "TRACE", "CONNECT", "OPTIONS")

    # Restricted/sensitive paths
    restricted_keywords: Tuple[str, ...] = (
        "/admin", "/administrator", "/wp-admin", "/config", "/.git", "/phpmyadmin",
        "/pma", "/manager/html", "/server-status", "/server-info"
    )

    # Ignore common assets for 404 clustering
    ignore_exts_for_404: Tuple[str, ...] = (".png", ".jpg", ".jpeg", ".gif", ".ico",
                                            ".css", ".js", ".svg", ".webp", ".woff", ".woff2")

CFG = DetectorConfig()

# -------------------- PARSER --------------------

# Robust CLF-ish line with escaped quotes handled
LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>(?:[^"\\]|\\.)*)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<ref>(?:[^"\\]|\\.)*)"\s+"(?P<agent>(?:[^"\\]|\\.)*)")?'
    r'(?:\s+(?P<extra>.*))?$'
)
TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"

REQ_RE = re.compile(
    r'(?P<method>[A-Za-z]+)\s+(?P<path>\S+)'
    r'(?:\s+HTTP/(?P<httpver>[0-9.]+))?$'
)

def parse_line(line: str):
    m = LOG_RE.match(line.rstrip("\n"))
    if not m:
        return None
    try:
        ip = m.group("ip")
        ts = int(datetime.strptime(m.group("time"), TIME_FMT).timestamp())
        req = m.group("request") or ""
        m2 = REQ_RE.match(req)

        if m2:
            method = (m2.group("method") or "").upper()
            path = m2.group("path") or ""
        else:
            method, path = "", ""

        status = int(m.group("status"))
        agent = m.group("agent") or ""

        return ip, ts, method, path, status, agent
    except Exception:
        return None

# -------------------- DETECTION HELPERS --------------------

def is_login_path(path: str) -> bool:
    low = path.lower()
    return any(k in low for k in CFG.login_keywords)

def is_restricted_path(path: str) -> bool:
    low = path.lower()
    return any(k in low for k in CFG.restricted_keywords)

def has_ignored_ext(path: str) -> bool:
    low = path.lower()
    return any(low.endswith(ext) for ext in CFG.ignore_exts_for_404)

# -------------------- CORE ANALYSIS (stream) --------------------

def analyze_stream(lines_iter) -> Dict[str, Any]:
    login_hits = Counter()
    fourxx = Counter()
    per_second = Counter()
    suspicious_methods = []
    restricted_events = []

    for line in lines_iter:
        parsed = parse_line(line)
        if not parsed:
            continue
        ip, ts, method, path, status, agent = parsed

        # brute force: hits to login-like endpoints
        if is_login_path(path):
            login_hits[ip] += 1

        # scanning: clustered 4xx ignoring common assets
        if 400 <= status < 500 and not has_ignored_ext(path):
            fourxx[ip] += 1

        # DoS: per-second spike
        per_second[(ip, ts)] += 1

        # suspicious methods
        if method not in CFG.allowed_methods and method in CFG.flag_methods:
            suspicious_methods.append({
                "ip": ip, "ts": ts, "method": method, "path": path, "status": status, "agent": agent
            })

        # restricted access (401/403) or sensitive paths
        if status in (401, 403) or is_restricted_path(path):
            restricted_events.append({
                "ip": ip, "ts": ts, "method": method, "path": path, "status": status, "agent": agent
            })

    return {
        "login_hits": login_hits,
        "fourxx": fourxx,
        "per_second": per_second,
        "suspicious_methods": suspicious_methods,
        "restricted_events": restricted_events,
    }

# -------------------- MERGE & FINAL FLAGS --------------------

def merge_counters(dst: Counter, src: Counter):
    for k, v in src.items():
        dst[k] += v

def merge_results(parts: List[Dict[str, Any]]) -> Dict[str, Any]:
    login_hits = Counter()
    fourxx = Counter()
    per_second = Counter()
    suspicious_methods = []
    restricted_events = []

    for part in parts:
        merge_counters(login_hits, part["login_hits"])
        merge_counters(fourxx, part["fourxx"])
        merge_counters(per_second, part["per_second"])
        suspicious_methods.extend(part["suspicious_methods"])
        restricted_events.extend(part["restricted_events"])

    return {
        "login_hits": login_hits,
        "fourxx": fourxx,
        "per_second": per_second,
        "suspicious_methods": suspicious_methods,
        "restricted_events": restricted_events,
    }

def finalize_flags(merged: Dict[str, Any]) -> Dict[str, Any]:
    brute_force_ips = [ip for ip, c in merged["login_hits"].items() if c >= CFG.brute_force_threshold]
    scan_ips = [ip for ip, c in merged["fourxx"].items() if c >= CFG.scan_4xx_threshold]

    dos_events = []
    for (ip, sec), c in merged["per_second"].items():
        if c >= CFG.dos_per_second_threshold:
            dos_events.append({"ip": ip, "second": sec, "count": c})
    dos_events.sort(key=lambda x: (-x["count"], x["ip"], x["second"]))

    return {
        "brute_force_ips": sorted(set(brute_force_ips)),
        "scan_ips": sorted(set(scan_ips)),
        "dos_events": dos_events,
        "suspicious_methods": merged["suspicious_methods"],
        "restricted_events": merged["restricted_events"],
        "stats": {
            "total_login_hits": sum(merged["login_hits"].values()),
            "total_4xx": sum(merged["fourxx"].values()),
            "unique_ips_seen": len(set(list(merged["login_hits"].keys()) + list(merged["fourxx"].keys()))),
        }
    }

# -------------------- RANGE / LIMIT HELPERS --------------------

def _empty_part():
    return {
        "login_hits": Counter(),
        "fourxx": Counter(),
        "per_second": Counter(),
        "suspicious_methods": [],
        "restricted_events": [],
    }

def _limit_end(filepath: str, limit_bytes: int) -> int:
    size = os.path.getsize(filepath)
    return min(size, max(0, limit_bytes))

def _clamp_ranges_to_limit(ranges: List[Tuple[int, int]], limit_end: int) -> List[Tuple[int, int]]:
    out = []
    for s, e in ranges:
        if s >= limit_end:
            break
        out.append((s, min(e, limit_end)))
    return out

def _file_ranges(filepath: str, chunks: int) -> List[Tuple[int, int]]:
    """Split file into 'chunks' byte ranges aligned to newline boundaries."""
    size = os.path.getsize(filepath)
    if chunks <= 1 or size == 0:
        return [(0, size)]

    approx = size // chunks
    ranges = []
    with open(filepath, "rb") as f:
        start = 0
        for i in range(chunks - 1):
            f.seek((i + 1) * approx)
            _ = f.readline()   # advance to next newline
            end = f.tell()
            ranges.append((start, end))
            start = end
        ranges.append((start, size))
    return ranges

def _file_ranges_by_size(filepath: str, chunk_bytes: int) -> List[Tuple[int, int]]:
    """Split file into ~chunk_bytes ranges, aligned to newline boundaries."""
    size = os.path.getsize(filepath)
    if chunk_bytes <= 0 or size == 0:
        return [(0, size)]

    ranges = []
    with open(filepath, "rb") as f:
        start = 0
        while start < size:
            end_guess = min(start + chunk_bytes, size)
            if end_guess < size:
                f.seek(end_guess)
                _ = f.readline()       # advance to next newline
                end = f.tell()
                if end == end_guess:   # already at newline
                    end = end_guess
            else:
                end = size
            ranges.append((start, end))
            start = end
    return ranges


def _file_ranges_limited(filepath: str, chunks: int, end_limit: int) -> List[Tuple[int, int]]:
    """Split only [0, end_limit] into 'chunks' aligned to newline boundaries."""
    if chunks <= 1 or end_limit <= 0:
        return [(0, end_limit)]
    approx = max(1, end_limit // chunks)
    ranges = []
    with open(filepath, "rb") as f:
        start = 0
        for i in range(chunks - 1):
            f.seek(min((i + 1) * approx, end_limit))
            _ = f.readline()                 # align to next newline
            end = min(f.tell(), end_limit)
            ranges.append((start, end))
            start = end
        ranges.append((start, end_limit))
    return ranges
# -------------------- MP WORKER --------------------

def _init_worker():
    # Workers ignore Ctrl+C; main process handles it and kills the pool.
    signal.signal(signal.SIGINT, signal.SIG_IGN)

def _analyze_range(args) -> Dict[str, Any]:
    """Worker: analyze a byte range of the file (opened per process)."""
    filepath, start, end = args
    with open(filepath, "rb") as fb:
        fb.seek(start)
        def line_iter():
            for raw in fb:
                pos = fb.tell()
                if pos > end:
                    break  # do NOT yield the crossing line
                yield raw.decode("utf-8", errors="ignore")
        return analyze_stream(line_iter())

# -------------------- SERIAL & PARALLEL --------------------

def analyze_serial(filepath: str, limit_bytes: int = 0) -> Dict[str, Any]:
    if limit_bytes and limit_bytes > 0:
        end = _limit_end(filepath, limit_bytes)
        if end == 0:
            merged = merge_results([_empty_part()])
        else:
            part = _analyze_range((filepath, 0, end))  # newline-safe cutoff
            merged = merge_results([part])
        return finalize_flags(merged)

    # no limit: normal full-file path
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        part = analyze_stream(f)
    merged = merge_results([part])
    return finalize_flags(merged)

def analyze_parallel(filepath: str, workers: Optional[int] = None,
                     chunk_bytes: Optional[int] = None, limit_bytes: int = 0) -> Dict[str, Any]:
    end_limit = _limit_end(filepath, limit_bytes) if (limit_bytes and limit_bytes > 0) else None

    # choose ranges honoring the limit
    if end_limit is not None:
        if chunk_bytes and chunk_bytes > 0:
            ranges = _clamp_ranges_to_limit(_file_ranges_by_size(filepath, chunk_bytes), end_limit)
        else:
            if workers is None or workers < 1:
                workers = min(4, cpu_count())
            ranges = _file_ranges_limited(filepath, workers or 1, end_limit)
    else:
        if chunk_bytes and chunk_bytes > 0:
            ranges = _file_ranges_by_size(filepath, chunk_bytes)
        else:
            if workers is None:
                workers = min(4, cpu_count())
            ranges = _file_ranges(filepath, workers or 1)

    if not ranges:
        return finalize_flags(merge_results([_empty_part()]))

    if workers is None or workers < 1:
        workers = min(cpu_count(), len(ranges))
    workers = max(1, min(workers, len(ranges), cpu_count()))

    args = [(filepath, s, e) for (s, e) in ranges]

    parts = []
    pool = Pool(processes=workers, initializer=_init_worker)
    try:
        # iterator form allows fast Ctrl+C
        for part in pool.imap_unordered(_analyze_range, args, chunksize=1):
            parts.append(part)
    except KeyboardInterrupt:
        pool.terminate()
        pool.join()
        raise SystemExit(130)
    else:
        pool.close()
        pool.join()

    merged = merge_results(parts)
    return finalize_flags(merged)

# -------------------- CALIBRATION & ESTIMATES --------------------

def calibrate(filepath: str, sample_lines: int = 200_000) -> float:
    """Measure serial throughput (lines/sec) on first N lines."""
    t0 = time.perf_counter()
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        part = analyze_stream(itertools.islice(f, sample_lines))
        _ = sum(part["login_hits"].values()) + sum(part["fourxx"].values())
    t1 = time.perf_counter()
    elapsed = t1 - t0
    lps = sample_lines / elapsed if elapsed > 0 else float("inf")
    print(f"[calibrate] processed ~{sample_lines:,} lines in {elapsed:.3f}s → {lps:,.0f} lines/sec")
    return lps

def amdahl_time(n_lines: int, p: int, r1: float,
                f: float = 0.92, overhead_fixed: float = 0.4, overhead_per_worker: float = 0.08) -> float:
    compute_serial = n_lines / r1
    factor = (1.0 - f) + f / max(1, p)
    return compute_serial * factor + (overhead_fixed + overhead_per_worker * p)

def amdahl_time_ideal(n_lines: int, p: int, r1: float = 220_000,
                      f: float = 0.97, overhead_fixed: float = 0.03, overhead_per_worker: float = 0.003) -> float:
    compute_serial = n_lines / r1
    factor = (1.0 - f) + f / max(1, p)
    return compute_serial * factor + (overhead_fixed + overhead_per_worker * p)

# -------------------- CLI --------------------

def _print_results(tag: str, elapsed: float, result: Dict[str, Any]):
    print(f"Mode: {tag}")
    print(f"Elapsed: {elapsed:.3f} s")

    print("\n== Brute-force IPs ==")
    print("\n".join(result["brute_force_ips"]) or "(none)")

    print("\n== Scanning IPs (clustered 4xx) ==")
    print("\n".join(result["scan_ips"]) or "(none)")

    print("\n== DoS events (per-second spikes) ==")
    if not result["dos_events"]:
        print("(none)")
    else:
        for e in result["dos_events"][:50]:
            ts_str = datetime.utcfromtimestamp(e["second"]).strftime("%Y-%m-%d %H:%M:%S")
            print(f"{e['ip']}  {ts_str}  {e['count']} req/s")

    print("\n== Suspicious methods ==")
    if not result["suspicious_methods"]:
        print("(none)")
    else:
        for e in result["suspicious_methods"][:50]:
            ts_str = datetime.utcfromtimestamp(e["ts"]).strftime("%Y-%m-%d %H:%M:%S")
            print(f"{e['ip']}  {ts_str}  {e['method']} {e['path']}  {e['status']}")

    print("\n== Restricted access events ==")
    if not result["restricted_events"]:
        print("(none)")
    else:
        for e in result["restricted_events"][:50]:
            ts_str = datetime.utcfromtimestamp(e["ts"]).strftime("%Y-%m-%d %H:%M:%S")
            print(f"{e['ip']}  {ts_str}  {e['method']} {e['path']}  {e['status']}")

def main():
    import argparse
    ap = argparse.ArgumentParser(description="Parallel Apache Log Security Analyzer")
    ap.add_argument("logfile", help="Path to Apache access log")

    # parallelism
    ap.add_argument("--parallel", type=int, default=0, help="Workers to use (0=serial, N=processes)")

    # chunking options
    ap.add_argument("--chunk-bytes", type=int, default=0,
                    help="Split file into chunks of N bytes (newline-aligned) for parallel processing.")
    ap.add_argument("--chunk-mb", type=float, default=0.0,
                    help="Convenience: chunk size in MiB. If set, overrides --chunk-bytes if larger.")

    # hard read limit (to analyze only first part of big files)
    ap.add_argument("--limit-bytes", type=int, default=0,
                    help="Only read the first N bytes of the file (e.g. 536870912 for 0.5 GiB).")
    ap.add_argument("--limit-gb", type=float, default=0.0,
                    help="Only read the first N GiB (1024^3 bytes). Example: --limit-gb 0.5")

    # misc
    ap.add_argument("--json", action="store_true", help="Output JSON")
    ap.add_argument("--calibrate", action="store_true", help="Calibrate serial throughput on 200k lines")
    ap.add_argument("--estimate", action="store_true", help="Estimate times (measured R1)")
    ap.add_argument("--estimate-ideal", action="store_true", help="Estimate times on ideal machine")

    args = ap.parse_args()

    # resolve sizes
    limit_bytes = args.limit_bytes
    if args.limit_gb and args.limit_gb > 0:
        gib = int(args.limit_gb * (1024 ** 3))
        limit_bytes = max(limit_bytes, gib)

    chunk_bytes = args.chunk_bytes
    if args.chunk_mb and args.chunk_mb > 0:
        chunk_bytes = max(chunk_bytes, int(args.chunk_mb * (1024 ** 2)))

    # calibrate / estimate modes
    if args.calibrate:
        r1 = calibrate(args.logfile)
        print(f"Serial throughput (R1) ≈ {r1:,.0f} lines/sec")
        return

    if args.estimate or args.estimate_ideal:
        sizes = [100_000, 500_000, 1_000_000, 2_000_000, 5_000_000]
        workers = [1, 2, 4, 8, 16, 32]
        if args.estimate:
            r1 = calibrate(args.logfile)
            print("\n[Measured-machine estimates]")
            for N in sizes:
                print(f"\nN = {N:,}")
                for p in workers:
                    t = amdahl_time(N, p, r1)
                    print(f"  workers={p:>2} -> {t:6.3f} s")
        if args.estimate_ideal:
            print("\n[Ideal-machine estimates]")
            for N in sizes:
                print(f"\nN = {N:,}")
                for p in workers:
                    t = amdahl_time_ideal(N, p)
                    print(f"  workers={p:>2} -> {t:6.3f} s")
        return

    # run
    t0 = time.perf_counter()
    try:
        if args.parallel and args.parallel > 1:
            result = analyze_parallel(
                args.logfile,
                workers=args.parallel,
                chunk_bytes=(chunk_bytes or None),
                limit_bytes=limit_bytes
            )
            mode = f"{args.parallel} workers"
        else:
            if chunk_bytes and chunk_bytes > 0:
                result = analyze_parallel(
                    args.logfile,
                    workers=None,
                    chunk_bytes=chunk_bytes,
                    limit_bytes=limit_bytes
                )
                mode = f"auto workers (chunk_bytes={chunk_bytes})"
            else:
                result = analyze_serial(args.logfile, limit_bytes=limit_bytes)
                mode = "serial"
    except KeyboardInterrupt:
        print("\n[ctrl-c] Cancelled by user. Exiting cleanly.")
        sys.exit(130)
    t1 = time.perf_counter()

    if args.json:
        print(json.dumps({"mode": mode, "elapsed_s": t1 - t0, "result": result}, indent=2))
    else:
        _print_results(mode, t1 - t0, result)

if __name__ == "__main__":
    # Windows-safe entrypoint for multiprocessing
    main()
